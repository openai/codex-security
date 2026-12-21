import { Ajv } from "ajv";
import assert from "node:assert/strict";
import { test } from "node:test";
import { fakeComparison } from "./deep_scan_coordinator_fixture.ts";
import { importSource } from "./import-module.ts";

const { checkSameFix, compareRecords } = await importSource(
  "src/deep-scan/same-fix.ts",
);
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
  ["non-integer evidence", [{ ...review, leftEvidence: "0" }], [confirmation]],
  ...[false, {}, "", null].map((survivingPaths) => [
    `surviving paths ${JSON.stringify(survivingPaths)}`,
    [review],
    [{ ...confirmation, survivingPaths }],
  ]),
]) {
  test(`invalid ${pass} preserves the two findings`, async () => {
    const matches = await checkSameFix(
      groups,
      [],
      records,
      new Map(),
      new Map([
        [0, [{ title: "Left" }]],
        [1, [{ title: "Right" }]],
      ]),
      fakeComparison(async (_prompt, schema) =>
        JSON.stringify(
          "reviews" in schema.properties ? { reviews } : { sources },
        ),
      ),
      assert.fail,
    );
    assert.equal(matches.size, 0);
  });
}

for (const stage of ["reviews", "sources"]) {
  test(`malformed duplicate ${stage} veto only their own pair`, async () => {
    const groups = [0, 1, 2].map((id) => ({ id, worker: id === 2 ? 0 : -1 }));
    const matches = await checkSameFix(
      groups,
      [],
      [...records, records[0]],
      new Map(),
      new Map(groups.map(({ id }) => [id, [{ title: String(id) }]])),
      fakeComparison(async (_prompt, schema) => {
        if ("reviews" in schema.properties) {
          return JSON.stringify({
            reviews: [
              review,
              { ...review, pair: 1 },
              ...(stage === "reviews" ? [{ pair: 0 }] : []),
            ],
          });
        }
        return JSON.stringify({
          sources:
            stage === "reviews"
              ? [confirmation]
              : [
                  confirmation,
                  { ...confirmation, id: 1 },
                  { id: 0, same: true, survivingPaths: false },
                ],
        });
      }),
      assert.fail,
    );
    assert.deepEqual(matches, new Map([[2, new Set([1])]]));
  });
}

test("comparison schemas require full native replies and accept abbreviated explanations on read", async () => {
  const ajv = new Ajv();
  const defect = { path: "fixture.ts", reports: [{ id: 0, evidence: 0 }] };
  const compare = fakeComparison(async (_prompt, schema) => {
    function replies(full: object, abbreviated: object) {
      const validate = ajv.compile(schema);
      assert.equal(validate(full), true);
      assert.equal(validate(abbreviated), false);
      assert.equal(validate({ ...full, extra: true }), false);
      return JSON.stringify(abbreviated);
    }
    if ("defects" in schema.properties) {
      const described = {
        ...defect,
        operation: "lookup",
        failure: "unchecked",
      };
      return replies(
        { defects: [described], uncertain: [] },
        { defects: [defect], uncertain: [] },
      );
    }
    if ("reviews" in schema.properties)
      return replies(
        { reviews: [{ ...review, reason: "same lookup" }] },
        { reviews: [review] },
      );
    return replies(
      { sources: [{ ...confirmation, fixA: "check", fixB: "check" }] },
      { sources: [confirmation] },
    );
  });
  assert.deepEqual(await compareRecords(records, compare), new Map([[0, [0]]]));
  const matches = await checkSameFix(
    groups,
    [],
    records,
    new Map(),
    new Map(groups.map(({ id }) => [id, [{ title: String(id) }]])),
    compare,
    assert.fail,
  );
  assert.deepEqual(matches, new Map([[1, new Set([0])]]));
  await assert.rejects(
    compareRecords(
      records,
      fakeComparison(async () =>
        JSON.stringify({ defects: [defect], uncertain: "" }),
      ),
    ),
  );
});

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
    fakeComparison(async (prompt, schema) => {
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
    }),
    assert.fail,
  );
  assert.deepEqual(observed, [
    [left.attackPath, left.validation],
    [changedAttack.attackPath, left.validation],
    [left.attackPath, changedValidation.validation],
  ]);
  assert.deepEqual(matches.get(1), new Set([0]));
});

for (const survivingPaths of [[], ["unfixed path"]]) {
  const outcome = survivingPaths.length ? "stays separate" : "matches";
  test(`a pair spanning batches ${outcome} after the final batch`, async () => {
    const batches: number[] = [];
    const matches = await checkSameFix(
      groups,
      [],
      records,
      new Map(),
      new Map([
        [0, [{ title: "A" }, { title: "B" }, { title: "C" }]],
        [1, [{ title: "X" }, { title: "Y" }]],
      ]),
      fakeComparison(async (prompt, schema) => {
        if ("reviews" in schema.properties)
          return JSON.stringify({ reviews: [review] });
        const claims: { id: number }[] = JSON.parse(prompt.split("\n").at(-1)!);
        batches.push(claims.length);
        return JSON.stringify({
          sources: claims.map(({ id }) => ({
            ...confirmation,
            id,
            survivingPaths:
              batches.length === 2 && id === 0 ? survivingPaths : [],
          })),
        });
      }),
      assert.fail,
    );
    assert.deepEqual(batches, [4, 2]);
    assert.deepEqual(
      matches.get(1),
      survivingPaths.length ? undefined : new Set([0]),
    );
  });
}

test("an interrupted source retry keeps only fully confirmed pairs", async () => {
  const unavailable = new Error("comparison unavailable");
  const errors: unknown[] = [];
  const calls: string[][] = [];
  const matches = await checkSameFix(
    [0, 1, 2, 3].map((id) => ({ id, worker: id === 3 ? 0 : -1 })),
    [],
    [...records, ...records],
    new Map(),
    new Map([
      [0, [{ title: "Confirmed" }]],
      [1, [{ title: "Partial" }, { title: "Other path" }]],
      [2, [{ title: "Unconfirmed" }]],
      [3, [{ title: "Alias" }]],
    ]),
    fakeComparison(async (prompt, schema) => {
      const input = JSON.parse(prompt.split("\n").at(-1)!);
      if ("reviews" in schema.properties)
        return JSON.stringify({
          reviews: input.pairs.map(({ id }: { id: number }) => ({
            ...review,
            pair: id,
          })),
        });
      const claims: { id: number; B: { title: string } }[] = input;
      calls.push(claims.map(({ B }) => B.title));
      if (claims.length > 2) throw new Error("context_length_exceeded");
      if (claims.some(({ B }) => B.title === "Other path")) throw unavailable;
      return JSON.stringify({
        sources: claims.map(({ id }) => ({ ...confirmation, id })),
      });
    }),
    (error: unknown) => errors.push(error),
  );
  assert.deepEqual(calls, [
    ["Confirmed", "Partial", "Other path", "Unconfirmed"],
    ["Confirmed", "Partial"],
    ["Other path", "Unconfirmed"],
  ]);
  assert.deepEqual(errors, [unavailable]);
  assert.deepEqual(matches, new Map([[3, new Set([0])]]));
});
