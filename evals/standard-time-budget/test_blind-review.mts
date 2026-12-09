import assert from "node:assert/strict";
import test from "node:test";
import { adjudicate, prepareReview } from "./blind-review.mts";

const location = { path: "sample.ts", startLine: 1, endLine: 3 };
const finding = {
  title: "Example",
  locations: [{ ...location, metadata: "private" }],
  provenance: "private",
};
const arms = [
  {
    armId: "baseline",
    deliveries: [
      { visibleMs: 11, finding },
      { visibleMs: 10, finding },
      { visibleMs: 5, finding },
    ],
  },
  { armId: "candidate", deliveries: [] },
];

test("only on-time findings reach the reviewer, without arm or timing metadata", () => {
  const { packet, key } = prepareReview(arms, 10);
  assert.equal(packet.length, 2);
  assert.equal(new Set(packet.map(({ id }) => id)).size, 2);
  for (const item of packet) {
    assert.match(item.id, /^[a-f0-9-]{36}$/);
    assert.deepEqual(item, {
      id: item.id,
      title: "Example",
      locations: [location],
    });
  }
  assert.deepEqual(
    key[0].items.map(({ index }) => index),
    [1, 2],
  );
});

test("review late deliveries without moving their visibility to the scoring deadline", () => {
  const { key, packet } = prepareReview(arms, 5, 10);
  const decisions = packet.map(({ id }) => ({
    id,
    issueId: "shared",
    confirmed: true,
    reviewMinutes: 2,
  }));
  const [baseline, candidate] = adjudicate(key, decisions);
  assert.deepEqual(
    baseline.reviews.map(({ visibleMs, reviewMinutes }) => [
      visibleMs,
      reviewMinutes,
    ]),
    [
      [10, 2],
      [5, 2],
    ],
  );
  assert.deepEqual(candidate.reviews, []);
  for (const end of [4, Infinity, NaN]) {
    assert.throws(() => prepareReview(arms, 5, end), /window/);
  }
});

test("unblinding preserves duplicate review time and empty arms regardless of decision order", () => {
  const { key } = prepareReview(arms, 10);
  const issue = { issueId: "case-1", confirmed: true };
  const decisions = key[0].items.map(({ id }, index) => ({
    id,
    ...issue,
    reviewMinutes: index + 1,
    visibleMs: 0,
  }));
  assert.deepEqual(adjudicate(key, decisions.reverse()), [
    {
      armId: "baseline",
      reviews: [
        { ...issue, visibleMs: 10, reviewMinutes: 1 },
        { ...issue, visibleMs: 5, reviewMinutes: 2 },
      ],
    },
    { armId: "candidate", reviews: [] },
  ]);
});

test("reject ambiguous inputs and incomplete or inconsistent verdicts", () => {
  assert.throws(() => prepareReview(arms, NaN), /deadline/);
  assert.throws(() => prepareReview([...arms, ...arms], 10), /distinct/);
  const { key, packet } = prepareReview(arms, 10);
  const [first, second] = packet.map(({ id }) => ({
    id,
    issueId: "case-1",
    confirmed: false,
    reviewMinutes: 2,
  }));
  assert.throws(() => adjudicate(key, [first]), /Missing/);
  assert.throws(() => adjudicate(key, [first, first]), /Duplicate/);
  assert.throws(
    () => adjudicate(key, [first, second, { ...first, id: "other" }]),
    /Unknown/,
  );
  assert.throws(
    () => adjudicate(key, [first, { ...second, confirmed: true }]),
    /Conflicting/,
  );
  assert.throws(
    () => adjudicate(key, [first, { ...second, reviewMinutes: -1 }]),
    /Incomplete/,
  );
});

test("each arm keeps its own visibility time for a shared issue", () => {
  const { key, packet } = prepareReview(
    [
      { armId: "a", deliveries: [{ finding, visibleMs: 0 }] },
      { armId: "b", deliveries: [{ finding, visibleMs: 2 }] },
    ],
    2,
  );
  const issue = { issueId: "shared", confirmed: true, reviewMinutes: 1 };
  const decisions = packet.map(({ id }) => ({ id, ...issue }));
  assert.deepEqual(adjudicate(key, decisions), [
    { armId: "a", reviews: [{ ...issue, visibleMs: 0 }] },
    { armId: "b", reviews: [{ ...issue, visibleMs: 2 }] },
  ]);
});

test("reject zero-based and reversed source ranges before review", () => {
  for (const range of [{ startLine: 0 }, { startLine: 3, endLine: 1 }]) {
    const invalid = { ...finding, locations: [{ ...location, ...range }] };
    const deliveries = [{ visibleMs: 0, finding: invalid }];
    assert.throws(
      () => prepareReview([{ armId: "a", deliveries }], 0),
      /Invalid finding location/,
    );
  }
});
