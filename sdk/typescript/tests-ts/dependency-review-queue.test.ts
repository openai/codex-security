import { expect, expectTypeOf, test } from "bun:test";
import { DependencyAttemptStore } from "../src/validation/attempt-store.js";
import { approveDependencyClaims } from "../src/validation/analyzers/repository/claims.js";
import {
  createPremiseQueue,
  currentApproval,
  premiseKey,
} from "../src/validation/analyzers/repository/review-queue.js";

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
