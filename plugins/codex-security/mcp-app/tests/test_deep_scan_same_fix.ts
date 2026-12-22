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
// Compare the last group with each earlier one in a single worker.
function compareGroups(
  compare: ReturnType<typeof fakeComparison>,
  originals: object[][] = [[{ title: "Left" }], [{ title: "Right" }]],
  onError?: (error: unknown) => void,
) {
  return checkSameFix(
    originals.map((_, id) => ({
      id,
      worker: id === originals.length - 1 ? 0 : -1,
    })),
    [],
    originals.map(() => records[0]),
    new Map(),
    new Map(originals.map((rows, id) => [id, rows])),
    compare,
    onError ?? assert.fail,
  );
}
const review = { pair: 0, decision: "same", leftEvidence: 0, rightEvidence: 0 };
const confirmation = { id: 0, same: true, survivingPaths: [] };

function verdicts(reviews: unknown, sources: unknown) {
  return fakeComparison(async (_prompt, schema) =>
    JSON.stringify("reviews" in schema.properties ? { reviews } : { sources }),
  );
}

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
    const matches = await compareGroups(verdicts(reviews, sources));
    assert.equal(matches.size, 0);
  });
}

for (const stage of ["reviews", "sources"]) {
  test(`malformed duplicate ${stage} veto only their own pair`, async () => {
    const reviews: object[] = [review, { ...review, pair: 1 }];
    const sources: object[] = [confirmation];
    if (stage === "reviews") reviews.push({ pair: 0 });
    else
      sources.push(
        { ...confirmation, id: 1 },
        { id: 0, same: true, survivingPaths: false },
      );
    const matches = await compareGroups(
      verdicts(reviews, sources),
      ["A", "B", "C"].map((title) => [{ title }]),
    );
    assert.deepEqual(matches, new Map([[2, new Set([1])]]));
  });
}

test("comparison schemas require full native replies and accept abbreviated explanations on read", async () => {
  const ajv = new Ajv();
  const defect = { path: "fixture.ts", reports: [{ id: 0, evidence: 0 }] };
  const compare = fakeComparison(async (_prompt, schema) => {
    const replies = (key: string, row: object, explanation: object) => {
      const reply = key === "defects" ? { uncertain: [] } : {};
      const validate = ajv.compile(schema);
      const full = { ...reply, [key]: [{ ...row, ...explanation }] };
      const abbreviated = { ...reply, [key]: [row] };
      assert.equal(validate(full), true);
      assert.equal(validate(abbreviated), false);
      assert.equal(validate({ ...full, extra: true }), false);
      return JSON.stringify(abbreviated);
    };
    if ("defects" in schema.properties)
      return replies("defects", defect, {
        operation: "lookup",
        failure: "unchecked",
      });
    if ("reviews" in schema.properties)
      return replies("reviews", review, { reason: "same lookup" });
    return replies("sources", confirmation, { fixA: "check", fixB: "check" });
  });
  assert.deepEqual(await compareRecords(records, compare), new Map([[0, [0]]]));
  assert.deepEqual(await compareGroups(compare), new Map([[1, new Set([0])]]));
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
  const matches = await compareGroups(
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
    [
      [left, reordered, changedAttack, changedValidation],
      [right, right],
    ],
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
    const matches = await compareGroups(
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
      [
        [{ title: "A" }, { title: "B" }, { title: "C" }],
        [{ title: "X" }, { title: "Y" }],
      ],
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
  const matches = await compareGroups(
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
    [
      [{ title: "Confirmed" }],
      [{ title: "Partial" }, { title: "Other path" }],
      [{ title: "Unconfirmed" }],
      [{ title: "Alias" }],
    ],
    (error) => errors.push(error),
  );
  assert.deepEqual(calls, [
    ["Confirmed", "Partial", "Other path", "Unconfirmed"],
    ["Confirmed", "Partial"],
    ["Other path", "Unconfirmed"],
  ]);
  assert.deepEqual(errors, [unavailable]);
  assert.deepEqual(matches, new Map([[3, new Set([0])]]));
});
