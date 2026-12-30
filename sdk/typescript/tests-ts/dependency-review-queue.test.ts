import { expect, expectTypeOf, spyOn, test } from "bun:test";
import * as targets from "../src/targets.js";
import { DependencyAttemptStore } from "../src/validation/attempt-store.js";
import { approveDependencyClaims } from "../src/validation/analyzers/repository/claims.js";
import {
  createPremiseQueue,
  currentApproval,
  premiseKey,
  preparePremises,
} from "../src/validation/analyzers/repository/review-queue.js";
import { git, initGitFixture } from "./git-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("premises share a Git read across claims and check each range independently", async () => {
  await using directory = await scopedTemporaryDirectory("premise-sources-");
  const repo = directory.path;
  const path = "package.json";
  const lines = [
    "{\n",
    '  "name": "example",\n',
    '  "version": "1.0.0",\n',
    '  "private": true\n',
    "}\n",
  ];
  initGitFixture(repo, { [path]: lines.join("") });
  const revision = git(repo, "rev-parse", "HEAD");
  const claim = (id: string, ...numbers: number[]) => ({
    id,
    expectedRevision: 0,
    scope: "checkout",
    statement: id,
    sources: numbers.map((line) => ({ path, startLine: line, endLine: line })),
    receiptIds: [],
    dependencies: [],
  });
  const prepare = (...claims: ReturnType<typeof claim>[]) =>
    preparePremises(
      claims,
      repo,
      revision,
      new AbortController().signal,
      new Map(),
    );
  using calls = spyOn(targets, "gitOutput");
  const rows = await prepare(
    claim("package", 1, 2, 3),
    claim("visibility", 4, 5),
  );
  expect(rows.map(({ value }) => value.sources.map((s) => s.excerpt))).toEqual([
    lines.slice(0, 3),
    lines.slice(3),
  ]);
  expect(calls.mock.calls.map(([, args]) => args[0])).toEqual([
    "rev-parse",
    "ls-tree",
    "cat-file",
  ]);
  await expect(prepare(claim("invalid", 1, 6))).rejects.toThrow(
    /end of the Git file/,
  );
  expect(
    calls.mock.calls.filter(([, args]) => args[0] === "cat-file"),
  ).toHaveLength(2);
});

function premise(store: DependencyAttemptStore, id: string, previous = 0) {
  return store.recordClaim(
    "premise:" + id,
    {
      kind: "premise",
      scope: "checkout",
      statement: id + " at revision " + (previous + 1),
      receiptIds: [],
      sources: [],
      dependencies: [],
    },
    previous,
  );
}

test("independent claims finish while a correction waits for its own reviewer", async () => {
  const store = new DependencyAttemptStore(":memory:");
  const first = premise(store, "first");
  expectTypeOf<"note">().not.toExtend<typeof first.value.kind>();
  const second = premise(store, "second");
  const gate = Promise.withResolvers<void>();
  const batches: string[][] = [];
  const queue = createPremiseQueue({
    store,
    directory: ".",
    revision: "a".repeat(40),
    signal: new AbortController().signal,
    records: new Map(),
    assertWritable() {},
    async review(claims) {
      batches.push(claims.map(premiseKey));
      if (batches.length === 1) await gate.promise;
      approveDependencyClaims(
        store,
        claims,
        claims.map(({ id, revision, hash }) => ({
          id,
          revision,
          hash,
          approved: true,
          evidenceKeys: [],
          reason: "Checked.",
        })),
      );
    },
  });
  try {
    queue.enqueue([first]);
    queue.enqueue([second]);
    const revised = premise(store, "first", first.revision);
    queue.enqueue([revised, second]);
    const result = await queue.query({ ids: [second.id], wait: true });
    expect(result).toMatchObject([{ id: second.id, state: "approved" }]);
    expect(batches).toEqual([[premiseKey(first)], [premiseKey(second)]]);
    gate.resolve();
    await queue.drain();
    expect(batches.slice(2)).toEqual([[premiseKey(revised)]]);
    expect(currentApproval(store, first)).toBeUndefined();
    expect(currentApproval(store, revised)).toBeDefined();
    expect(currentApproval(store, second)).toBeDefined();
  } finally {
    gate.resolve();
    await queue.drain();
    store.close();
  }
});
