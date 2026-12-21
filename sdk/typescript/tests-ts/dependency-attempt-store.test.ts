import { expect, expectTypeOf, test } from "bun:test";
import { execFile } from "node:child_process";
import { Database } from "bun:sqlite";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../src/validation/attempt-store.js";
import { dependencyRecordHash as canonicalHash } from "../src/validation/record-hash.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("the store and receipt readers share the same canonical hash", () => {
  expect(dependencyRecordHash).toBe(canonicalHash);
  expect(dependencyRecordHash({ b: 2, a: 1 })).toBe(
    canonicalHash({ a: 1, b: 2 }),
  );
});

test("an attempt reopens with its original evidence and only accepts the same repository and commit", async () => {
  await using directory = await scopedTemporaryDirectory("dependency-attempt-");
  const file = join(directory.path, "attempt.sqlite");
  const identity = { repo: directory.path, sha: "a".repeat(40) };
  const input = { kind: "coverage" as const, limitations: ["Version unknown"] };
  const store = new DependencyAttemptStore(file);
  const receipt = {
    server: "package",
    tool: "inspect",
    arguments: {},
    result: { ...input, ["__proto__"]: { retained: true } },
    sha256: dependencyRecordHash(input),
  };
  try {
    store.bindIdentity(identity);
    expect(() =>
      store.transaction(() => {
        store.set("evidence", receipt.sha256, receipt);
        store.recordClaim("version", input);
        throw new Error("interrupted");
      }),
    ).toThrow("interrupted");
    expect(store.get("evidence", receipt.sha256)).toBeUndefined();
    expect(store.claim("version")).toBeUndefined();
    store.transaction(() => {
      store.set("evidence", receipt.sha256, receipt);
      return store.recordClaim("version", input, 0);
    });
  } finally {
    store.close();
  }
  const reopened = new DependencyAttemptStore(file, { create: false });
  try {
    reopened.bindIdentity(identity);
    for (const change of [{ repo: "other" }, { sha: "b".repeat(40) }]) {
      expect(() => reopened.bindIdentity({ ...identity, ...change })).toThrow(
        /different investigation/,
      );
    }
    const previous = reopened.claim("version");
    expect(previous).toEqual({
      id: "version",
      revision: 1,
      hash: dependencyRecordHash(input),
      value: input,
    });
    expect(reopened.get("evidence", receipt.sha256)).toEqual(receipt);
    expect(reopened.values("evidence")).toEqual([receipt]);
  } finally {
    reopened.close();
  }
});

test("rejects malformed stored records on both single and bulk reads without rewriting them", async () => {
  await using directory = await scopedTemporaryDirectory("invalid-record-");
  const file = join(directory.path, "attempt.sqlite");
  const store = new DependencyAttemptStore(file);
  const db = new Database(file);
  try {
    // Rejected writes must not replace a previously valid row.
    store.set("approved-use", "claim", 1);
    expect(() => store.set("approved-use", "claim", 0)).toThrow(
      "approved-use/claim",
    );
    expect(store.get("approved-use", "claim")).toBe(1);

    // String(Uint8Array.of(1)) is "1", a valid but unintended revision.
    db.query("UPDATE records SET value = X'01' WHERE id = 'claim'").run();
    expect(() => store.get("approved-use", "claim")).toThrow(
      "approved-use/claim",
    );
    expect(() => store.values("approved-use")).toThrow("approved-use/claim");
    store.set("approved-use", "claim", 1);

    db.query("INSERT INTO records VALUES ('approved-use', X'41', '1')").run();
    expect(() => store.values("approved-use")).toThrow(
      "Invalid investigation record ID for approved-use",
    );

    const sha256 = dependencyRecordHash("original");
    const receipt = {
      server: "fixture",
      tool: "inspect",
      arguments: {},
      result: {},
      sha256,
    };
    expect(() => store.set("evidence", "wrong", receipt)).toThrow(
      "Mismatched investigation key",
    );
    store.set("evidence", sha256, receipt);
    db.query("UPDATE records SET id = 'wrong' WHERE kind = 'evidence'").run();
    expect(() => store.get("evidence", "wrong")).toThrow(
      "Mismatched investigation key",
    );
    expect(() => store.values("evidence")).toThrow(
      "Mismatched investigation key",
    );
    expect(() =>
      store.set("dependency-review", "wrong", {
        id: "reviewed",
        revision: 1,
        hash: sha256,
        approved: true,
        evidenceKeys: [],
        reason: "Reviewed",
      }),
    ).toThrow("Mismatched investigation key");

    db.query("INSERT INTO records VALUES ('graph-change', '0', ?)").run(
      JSON.stringify({ trace: [{ scopes: [{ evidence: [{}] }] }, false] }),
    );
    expect(() => store.get("graph-change", "0")).toThrow("graph-change/0");

    const json = '{"observationIds":[42]}';
    db.query(
      "INSERT INTO records VALUES ('observation-batch', 'capture', ?)",
    ).run(json);
    expect(store.has("observation-batch", "capture")).toBeTrue();
    expect(() => store.get("observation-batch", "capture")).toThrow(
      "observation-batch/capture",
    );
    expect(() => store.values("observation-batch")).toThrow(
      "observation-batch/capture",
    );
    expect(
      db
        .query("SELECT value FROM records WHERE kind = 'observation-batch'")
        .get(),
    ).toEqual({ value: json });
    db.query(
      "UPDATE records SET value = ? WHERE kind = 'observation-batch'",
    ).run("private malformed input");
    expect(() => store.get("observation-batch", "capture")).toThrow(
      /^Invalid JSON in investigation record observation-batch\/capture\.$/,
    );
  } finally {
    db.close();
    store.close();
  }
});

test("store keys determine read and write types", () => {
  expectTypeOf((store: DependencyAttemptStore) => {
    // @ts-expect-error Plan IDs cannot address investigation records.
    store.get("investigation", "active");
    // @ts-expect-error Callers cannot select the result type.
    store.get<string>("approved-use", "claim");
    // @ts-expect-error Approved revisions are numbers.
    store.set("approved-use", "claim", "1");
    const packet = store.get("investigation", "packet");
    if (packet) {
      // @ts-expect-error A packet cannot replace the attempt context.
      store.set("investigation", "context", packet);
    }
    return store.get("approved-use", "claim");
  }).returns.toEqualTypeOf<number | undefined>();
  type Write = Parameters<DependencyAttemptStore["set"]>;
  expectTypeOf<
    ["approved-use" | "source-request", string, number]
  >().not.toExtend<Write>();
});

test("two processes replacing the same claim revision leave one winner and preserve history", async () => {
  await using directory = await scopedTemporaryDirectory("claim-revision-");
  const path = join(directory.path, "attempt.sqlite");
  const store = new DependencyAttemptStore(path);
  try {
    const first = store.recordClaim("version", {
      kind: "coverage",
      limitations: ["initial"],
    });
    expect(store.recordClaim("version", first.value)).toEqual(first);
    expect(() =>
      store.recordClaim("version", {
        kind: "coverage",
        limitations: ["different"],
      }),
    ).toThrow(/expected revision/);
    const module = new URL(
      "../src/validation/attempt-store.ts",
      import.meta.url,
    ).href;
    const contender = `
      const { DependencyAttemptStore } = await import(${JSON.stringify(module)});
      const [file, version] = process.argv.slice(1);
      const store = new DependencyAttemptStore(file, {create: false});
      try {
        store.recordClaim("version", {kind:"coverage",limitations:[version]}, 1);
        console.log(version);
      } catch (error) {
        if (!String(error).includes("expected revision")) throw error;
      } finally {
        store.close();
      }
    `;
    const run = promisify(execFile);
    const outcomes = await Promise.all(
      ["left", "right"].map((version) =>
        run(process.execPath, ["-e", contender, path, version]),
      ),
    );
    const winners = outcomes.map((row) => row.stdout.trim()).filter(Boolean);
    expect(winners).toHaveLength(1);
    expect(store.claim("version", 1)).toEqual(first);
    expect(store.claim("version")).toMatchObject({
      revision: 2,
      value: { kind: "coverage", limitations: [winners[0]] },
    });
    expect(store.claims()).toEqual([store.claim("version")!]);
  } finally {
    store.close();
  }
});

test.each([
  {
    name: "version 1 investigation with source notes",
    sql: `
      PRAGMA application_id = 0x43534941;
      PRAGMA user_version = 1;
      CREATE TABLE records (kind TEXT, id TEXT, value TEXT, PRIMARY KEY (kind, id));
      INSERT INTO records VALUES ('source-note', 'sample', '{"investigator_assertion":{"claim":"decode"}}');
    `,
    error: /original CLI.*new --state/,
  },
  {
    name: "database from another application",
    sql: "CREATE TABLE jobs (name); INSERT INTO jobs VALUES ('running')",
    error: /Unrecognized investigation database/,
  },
])("preserves a $name on open", async ({ sql, error }) => {
  await using directory = await scopedTemporaryDirectory("existing-state-");
  const file = join(directory.path, "attempt.sqlite");
  const db = new Database(file);
  db.exec(sql);
  db.close();
  const before = await readFile(file);
  for (const create of [false, true]) {
    expect(() => new DependencyAttemptStore(file, { create })).toThrow(error);
    expect(await readFile(file)).toEqual(before);
  }
});

test("checks claim hash, shape and metadata before reusing a revision", async () => {
  await using directory = await scopedTemporaryDirectory("invalid-claim-");
  const file = join(directory.path, "attempt.sqlite");
  const store = new DependencyAttemptStore(file);
  const db = new Database(file);
  const value = {
    kind: "premise" as const,
    dependencies: [],
    receiptIds: [],
    scope: "checkout",
    sources: [],
    statement: "First review",
  };
  try {
    const id = "premise:one";
    const first = store.recordClaim(id, value);
    // @ts-expect-error Premise sources must be bound citations.
    expect(() => store.recordClaim(id, { ...value, sources: 42 }, 1)).toThrow(
      "Invalid investigation claim",
    );
    expect(() =>
      store.recordClaim(id, { kind: "coverage", limitations: [] }, 1),
    ).toThrow("Invalid investigation claim");
    expect(store.claim(id)).toEqual(first);
    store.recordClaim(id, { ...value, statement: "Second review" }, 1);
    db.query("UPDATE claims SET value = ? WHERE revision = 2").run(
      JSON.stringify(value),
    );
    expect(() => store.claim(id)).toThrow("hash mismatch");
    expect(() => store.claims()).toThrow("hash mismatch");
    expect(() => store.recordClaim(id, value, 2)).toThrow("hash mismatch");
    expect(store.claim(id, 1)).toEqual(first);

    // Even when the hash matches, reject an invalid payload or revision.
    db.query(
      "UPDATE claims SET value = 'null', hash = ? WHERE revision = 2",
    ).run(dependencyRecordHash(null));
    expect(() => store.claim(id, 2)).toThrow("Invalid investigation claim");
    db.query("UPDATE claims SET revision = 0 WHERE revision = 1").run();
    expect(() => store.claim(id, 0)).toThrow("Invalid investigation claim");
  } finally {
    db.close();
    store.close();
  }
});
