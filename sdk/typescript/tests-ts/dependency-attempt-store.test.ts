import { expect, test } from "bun:test";
import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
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

test("asynchronous database callbacks cannot commit writes", async () => {
  const store = new DependencyAttemptStore(":memory:");
  try {
    const deferredWrite = async () => {
      await Promise.resolve();
      store.set("evidence", "deferred", "written outside the transaction");
      throw new Error("deferred failure");
    };
    // @ts-expect-error JavaScript callers can supply an async function.
    expect(() => store.transaction(deferredWrite)).toThrow(/synchronous/);
    // @ts-expect-error Read snapshots also expire when the callback returns.
    expect(() => store.read(deferredWrite)).toThrow(/synchronous/);
    const returnsPromise = () => {
      store.set("evidence", "initial", "written before returning a promise");
      return Promise.reject(new Error("rejected write"));
    };
    // @ts-expect-error An ordinary function returning a promise is asynchronous too.
    expect(() => store.transaction(returnsPromise)).toThrow(/synchronous/);
    await Promise.resolve();
    expect(store.keys("evidence")).toEqual([]);
  } finally {
    store.close();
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
        console.log(JSON.stringify(store.recordClaim("version", {version}, 1)));
      } catch (error) {
        if (!String(error).includes("expected revision")) throw error;
        console.log("null");
      } finally {
        store.close();
      }
    `;
    const outcomes = await Promise.all(
      ["left", "right"].map(async (version) =>
        JSON.parse(
          (
            await promisify(execFile)(process.execPath, [
              "-e",
              contender,
              path,
              version,
            ])
          ).stdout,
        ),
      ),
    );
    const winners = outcomes.filter(Boolean);
    expect(winners).toHaveLength(1);
    expect(store.claim("version", 1)).toEqual(first);
    expect(store.claim("version")?.revision).toBe(2);
    expect(store.claims()).toEqual(winners);
  } finally {
    store.close();
  }
});

test("refuses to initialize over an unrelated file", async () => {
  await using directory = await scopedTemporaryDirectory("unrelated-state-");
  const file = join(directory.path, "existing.data");
  await writeFile(file, "a different file");
  expect(() => new DependencyAttemptStore(file)).toThrow();
  expect(await readFile(file, "utf8")).toBe("a different file");
});
