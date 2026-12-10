import { expect, test } from "bun:test";
import { execFile } from "node:child_process";
import { Database } from "bun:sqlite";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../src/exploitability/attempt-store.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("an attempt reopens with its original evidence and only accepts the same repository and commit", async () => {
  await using directory = await scopedTemporaryDirectory("dependency-attempt-");
  const file = join(directory.path, "attempt.sqlite");
  const identity = { repo: directory.path, sha: "a".repeat(40) };
  const input = { version: "1.0.0", path: "package.json" };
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
    const first = store.recordClaim("version", { version: "initial" });
    expect(store.recordClaim("version", first.value)).toEqual(first);
    expect(() =>
      store.recordClaim("version", { version: "different" }),
    ).toThrow(/expected revision/);
    const module = new URL(
      "../src/exploitability/attempt-store.ts",
      import.meta.url,
    ).href;
    const contender = `
      const { DependencyAttemptStore } = await import(${JSON.stringify(module)});
      const [file, version] = process.argv.slice(1);
      const store = new DependencyAttemptStore(file, {create: false});
      try {
        store.recordClaim("version", {version}, 1);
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
      value: { version: winners[0] },
    });
    expect(store.claims()).toEqual([store.claim("version")!]);
  } finally {
    store.close();
  }
});

test("earlier investigation files keep their original source notes intact", async () => {
  await using directory = await scopedTemporaryDirectory("prior-state-");
  const file = join(directory.path, "attempt.sqlite");
  const db = new Database(file);
  db.exec(`
    PRAGMA application_id = 0x43534941;
    PRAGMA user_version = 1;
    CREATE TABLE records (kind TEXT, id TEXT, value TEXT, PRIMARY KEY (kind, id));
    INSERT INTO records VALUES ('source-note', 'sample', '{"investigator_assertion":{"claim":"decode"}}');
  `);
  db.close();
  const before = await readFile(file);
  for (const create of [false, true]) {
    expect(() => new DependencyAttemptStore(file, { create })).toThrow(
      /original CLI.*new --state/,
    );
    expect(await readFile(file)).toEqual(before);
  }
});

test("opening an unrelated SQLite database leaves it intact", async () => {
  await using directory = await scopedTemporaryDirectory("unrelated-state-");
  const file = join(directory.path, "existing.sqlite");
  const db = new Database(file);
  db.exec("CREATE TABLE jobs (name); INSERT INTO jobs VALUES ('running')");
  db.close();
  const before = await readFile(file);
  expect(() => new DependencyAttemptStore(file)).toThrow(
    /Unrecognized investigation database/,
  );
  expect(await readFile(file)).toEqual(before);
});
