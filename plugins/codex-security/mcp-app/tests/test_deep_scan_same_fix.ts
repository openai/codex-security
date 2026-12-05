import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const { checkSameFix } = await importSource("src/deep-scan/same-fix.ts");
const records = [0, 1].map(() => ({
  locations: [["fixture.ts", 1, 1]],
  evidence: [["fixture.ts", "lookup(id)"]],
}));
const groups = [
  { id: 0, worker: -1 },
  { id: 1, worker: 0 },
];
const review = { pair: 0, decision: "same", leftEvidence: 0, rightEvidence: 0 };
const confirmation = { id: 0, same: true, survivingPaths: [] };

for (const [pass, reviews, sources] of [
  ["pair review", [review, { ...review, decision: "keep" }], [confirmation]],
  [
    "source confirmation",
    [review],
    [confirmation, { ...confirmation, same: false }],
  ],
  ["non-boolean confirmation", [review], [{ ...confirmation, same: "false" }]],
]) {
  test(`contradictory ${pass} preserves the two findings`, async () => {
    const matches = await checkSameFix(
      groups,
      [],
      records,
      new Map(),
      new Map([
        [0, [{ title: "Left" }]],
        [1, [{ title: "Right" }]],
      ]),
      async (_prompt: string, schema: { properties: object }) =>
        JSON.stringify(
          "reviews" in schema.properties ? { reviews } : { sources },
        ),
      assert.fail,
    );
    assert.equal(matches.size, 0);
  });
}

test("repeated observations are compared once without dropping distinct attack or validation evidence", async () => {
  const left = {
    title: "Left",
    attackPath: { impact: "read", resource: "tenant" },
    validation: { evidence: "test A" },
  };
  const right = { title: "Right" };
  const reordered = {
    ...left,
    attackPath: { resource: "tenant", impact: "read" },
  };
  const changedAttack = {
    ...left,
    attackPath: { impact: "write", resource: "tenant" },
  };
  const changedValidation = { ...left, validation: { evidence: "test B" } };
  const observed: unknown[] = [];
  const matches = await checkSameFix(
    groups,
    [],
    records,
    new Map(),
    new Map([
      [0, [left, reordered, changedAttack, changedValidation]],
      [1, [right, right]],
    ]),
    async (prompt: string, schema: { properties: object }) => {
      const input = JSON.parse(prompt.split("\n").at(-1)!);
      if ("reviews" in schema.properties) {
        assert.equal(input.reports[0].attached.length, 2);
        return JSON.stringify({ reviews: [review] });
      }
      for (const { B } of input) observed.push([B.attackPath, B.validation]);
      return JSON.stringify({
        sources: input.map(({ id }: { id: number }) => ({
          ...confirmation,
          id,
        })),
      });
    },
    assert.fail,
  );
  assert.deepEqual(observed, [
    [left.attackPath, left.validation],
    [changedAttack.attackPath, left.validation],
    [left.attackPath, changedValidation.validation],
  ]);
  assert.deepEqual(matches.get(1), new Set([0]));
});

function compareObservations(
  workers: number[],
  compare: (prompt: string, schema: { properties: object }) => Promise<string>,
  onError: (error: unknown) => void,
) {
  const observed = workers.map((worker, id) => ({ id, worker }));
  return checkSameFix(
    observed,
    [],
    observed.map(() => records[0]),
    new Map(),
    new Map(observed.map((g) => [g.id, [{ title: "Report " + g.id }]])),
    compare,
    onError,
  );
}

test("a failed comparison waits for every started worker batch", async () => {
  const release = Promise.withResolvers<void>();
  let started = 0;
  let finished = false;
  const pending = compareObservations(
    [0, 1, 2],
    async () => {
      if (++started === 1) throw new Error("comparison failed");
      await release.promise;
      return JSON.stringify({ reviews: [] });
    },
    (error) => {
      throw error;
    },
  );
  const rejected = assert.rejects(pending, /comparison failed/).then(() => {
    finished = true;
  });
  try {
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(started, 2);
    assert.equal(finished, false);
  } finally {
    release.resolve();
  }
  await rejected;
});

test("a stale decision for a failed batch cannot affect later pairs", async () => {
  const sizes: number[] = [];
  const failures: unknown[] = [];
  const expected = new Map<number, Set<number>>();
  const matches = await compareObservations(
    Array(9).fill(0),
    async (prompt, schema) => {
      const input = JSON.parse(prompt.split("\n").at(-1)!);
      if ("reviews" in schema.properties) {
        const { pairs } = input;
        sizes.push(pairs.length);
        if (sizes.length === 1) throw new Error("review failed");
        const last = pairs.at(-1);
        const valid = expected.get(last.right) ?? new Set<number>();
        valid.add(last.left);
        expected.set(last.right, valid);
        // ID zero belongs to the failed first batch.
        return JSON.stringify({
          reviews: [review, { ...review, pair: last.id }],
        });
      }
      return JSON.stringify({
        sources: input.map(({ id }: { id: number }) => ({
          ...confirmation,
          id,
        })),
      });
    },
    (error) => failures.push(error),
  );
  assert.deepEqual(sizes, [16, 16, 4]);
  assert.deepEqual(matches, expected);
  assert.equal(failures.length, 1);
});
