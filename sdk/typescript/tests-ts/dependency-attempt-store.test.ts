import { expect, test } from "bun:test";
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
  try {
    store.bindIdentity(identity);
    expect(() =>
      store.transaction(() => {
        store.set("evidence", "package", input);
        store.recordClaim("version", input);
        throw new Error("interrupted");
      }),
    ).toThrow("interrupted");
    expect(store.get("evidence", "package")).toBeUndefined();
    expect(store.claim("version")).toBeUndefined();
    store.transaction(() => {
      store.set("evidence", "package", input);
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
    expect(reopened.get("evidence", "package")).toEqual(input);
  } finally {
    reopened.close();
  }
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
