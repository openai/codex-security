import assert from "node:assert/strict";
import { test } from "node:test";
import { fakeComparison } from "./deep_scan_coordinator_fixture.ts";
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
