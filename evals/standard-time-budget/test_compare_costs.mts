import assert from "node:assert/strict";
import test from "node:test";
import { compareCosts } from "./compare-costs.mts";

const usdPerMillion = { input: 2, cachedInput: 1, output: 4 };
const attempt = {
  pair: 1,
  variant: "baseline",
  status: "completed",
  usage: {
    input_tokens: 1_000_000,
    cached_input_tokens: 400_000,
    cache_write_input_tokens: 100_000,
    output_tokens: 100_000,
    reasoning_output_tokens: 50_000,
  },
} as const;

test("one reference price includes failed attempts and counts subsets once", () => {
  const result = compareCosts(
    [
      attempt,
      { ...attempt, pair: 2, status: "failed" },
      { ...attempt, variant: "time-aware" },
    ],
    {
      usdPerMillion,
      chargedUsd: {
        "pair-1-baseline": 0,
        "pair-2-baseline": 3,
        "pair-1-time-aware": 5,
      },
    },
  );
  assert.equal(result.baseline.attempted, 2);
  assert.equal(result.baseline.failed, 1);
  assert.equal(result.baseline.fixedPrice.totalUsd, 4);
  assert.equal(result.baseline.actual.totalUsd, 3);
  assert.equal(result["time-aware"].fixedPrice.totalUsd, 2);
  assert.equal(result["time-aware"].actual.totalUsd, 5);
});

test("a missing pair leaves only the recorded subtotal", () => {
  const runs = [attempt, { ...attempt, variant: "time-aware" as const }];
  const prices = {
    usdPerMillion,
    chargedUsd: { "pair-1-baseline": 2, "pair-1-time-aware": 2 },
  };
  assert.equal(compareCosts(runs, prices).scope, "recorded attempts only");
  const result = compareCosts(runs, prices, { pairs: 2 });
  assert.equal(result.scope, "planned attempts");
  for (const arm of [result.baseline, result["time-aware"]]) {
    assert.equal(arm.missingResults, 1);
    for (const cost of [arm.fixedPrice, arm.actual]) {
      assert.equal(cost.knownUsd, 2);
      assert.equal(cost.totalUsd, null);
    }
  }
});

test("missing charges and missing counters are independent of zero", () => {
  const result = compareCosts(
    [
      attempt,
      { ...attempt, pair: 2, status: "failed", usage: null },
      { ...attempt, pair: 3, usage: { input_tokens: 0, output_tokens: 0 } },
    ],
    { usdPerMillion, chargedUsd: { "pair-2-baseline": 0 } },
  );
  assert.deepEqual(result.baseline.fixedPrice, {
    knownUsd: 2,
    missing: 2,
    totalUsd: null,
  });
  assert.deepEqual(result.baseline.actual, {
    knownUsd: 0,
    missing: 2,
    totalUsd: null,
  });
  assert.equal(result["time-aware"].actual.totalUsd, null);
  assert.equal(result["time-aware"].fixedPrice.totalUsd, null);
});

test("a missing cache read count keeps measured input and output in the subtotal", () => {
  const usage = { input_tokens: 10, output_tokens: 5 };
  const result = compareCosts([{ ...attempt, status: "failed", usage }], {
    usdPerMillion,
    chargedUsd: { "pair-1-baseline": 0.25 },
  });
  assert.deepEqual(result.baseline.fixedPrice, {
    knownUsd: 30 / 1_000_000,
    missing: 1,
    totalUsd: null,
  });
  assert.equal(result.baseline.actual.totalUsd, 0.25);
});

test("known writes cannot be priced as reads when the read count is missing", () => {
  function price(usage: unknown, cacheWrite: number) {
    return compareCosts([{ ...attempt, usage }], {
      usdPerMillion: { ...usdPerMillion, cacheWrite },
    }).baseline.fixedPrice;
  }
  const usage = {
    ...attempt.usage,
    cached_input_tokens: null,
  };
  assert.deepEqual(price(usage, 3), {
    knownUsd: 1.6,
    missing: 1,
    totalUsd: null,
  });
  assert.equal(price(usage, 0).knownUsd, 1.3);
  const partial = { ...usage, cache_write_input_tokens_reported: false };
  assert.equal(price(partial, 0).knownUsd, 0.4);
  assert.equal(price({ ...usage, cached_input_tokens: -1 }, 3).knownUsd, null);
  assert.equal(
    price({ ...usage, cache_write_input_tokens: 1_000_001 }, 3).knownUsd,
    null,
  );
});

test("overflowing usage leaves the reference price incomplete", () => {
  for (const input_tokens of [
    Number.MAX_SAFE_INTEGER,
    Number.MAX_SAFE_INTEGER + 1,
  ]) {
    const usage = { ...attempt.usage, input_tokens };
    const { fixedPrice } = compareCosts([{ ...attempt, usage }], {
      usdPerMillion,
    }).baseline;
    assert.deepEqual(fixedPrice, {
      knownUsd: null,
      missing: 1,
      totalUsd: null,
    });
  }
});

test("avoid double counting attempts and dropping unmatched charges", () => {
  assert.throws(
    () => compareCosts([attempt, attempt], { usdPerMillion }),
    /Duplicate attempt/,
  );
  assert.throws(
    () => compareCosts([attempt], { usdPerMillion, chargedUsd: { other: 3 } }),
    /Unmatched charge/,
  );
  assert.throws(
    () =>
      compareCosts([attempt], {
        usdPerMillion: { ...usdPerMillion, input: -1 },
      }),
    /nonnegative/,
  );
});

test("partial worker usage contributes only to the known subtotal", () => {
  const result = compareCosts(
    [
      { ...attempt, usage: { coverage: "partial", knownUsage: attempt.usage } },
      {
        ...attempt,
        pair: 2,
        usage: { coverage: "unavailable", knownUsage: null },
      },
    ],
    { usdPerMillion },
  );
  assert.deepEqual(result.baseline.fixedPrice, {
    knownUsd: 2,
    missing: 2,
    totalUsd: null,
  });
  assert.equal(result.baseline.actual.knownUsd, null);
});

test("missing results and recorded failures with partial usage count separately", () => {
  const result = compareCosts(
    [
      {
        ...attempt,
        status: "failed",
        usage: { coverage: "partial", knownUsage: attempt.usage },
      },
    ],
    { usdPerMillion },
    { pairs: 2 },
  );
  assert.equal(result.baseline.failed, 1);
  assert.equal(result.baseline.missingResults, 1);
  assert.deepEqual(result.baseline.fixedPrice, {
    knownUsd: 2,
    missing: 2,
    totalUsd: null,
  });
  assert.equal(result["time-aware"].attempted, 0);
  assert.equal(result["time-aware"].missingResults, 2);
  assert.deepEqual(result["time-aware"].actual, {
    knownUsd: null,
    missing: 2,
    totalUsd: null,
  });
});

test("cost comparisons reject invalid plans and out-of-plan attempts", () => {
  for (const pairs of [0, -1, 1.5, NaN, Infinity]) {
    assert.throws(
      () => compareCosts([], { usdPerMillion }, { pairs }),
      /pairs/,
    );
  }
  assert.throws(
    () =>
      compareCosts([{ ...attempt, pair: 2 }], { usdPerMillion }, { pairs: 1 }),
    /Invalid attempt/,
  );
});

test("separate write rates can reverse the comparison without changing charges", () => {
  const candidate = {
    ...attempt,
    variant: "time-aware" as const,
    usage: {
      ...attempt.usage,
      input_tokens: 900_000,
      cache_write_input_tokens: 400_000,
    },
  };
  const prices = {
    usdPerMillion: { ...usdPerMillion, cacheWrite: 3 },
    chargedUsd: { "pair-1-baseline": 1, "pair-1-time-aware": 0 },
  };
  const rows = [attempt, candidate];
  const flat = compareCosts(rows, { usdPerMillion });
  const priced = compareCosts(rows, prices);
  assert.equal(flat.baseline.fixedPrice.totalUsd, 2);
  assert.equal(flat["time-aware"].fixedPrice.totalUsd, 1.8);
  assert.equal(priced.baseline.fixedPrice.totalUsd, 2.1);
  assert.equal(priced["time-aware"].fixedPrice.totalUsd, 2.2);
  assert.equal(priced.baseline.actual.totalUsd, 1);
  assert.equal(priced["time-aware"].actual.totalUsd, 0);
  assert.deepEqual(priced.usdPerMillion, prices.usdPerMillion);
});

test("unknown writes bound fixed costs without inventing a total", () => {
  function cost(usage: unknown, cacheWrite: number) {
    return compareCosts([{ ...attempt, status: "failed", usage }], {
      usdPerMillion: { ...usdPerMillion, cacheWrite },
    }).baseline.fixedPrice;
  }
  const { cache_write_input_tokens, ...legacy } = attempt.usage;
  const partial = {
    ...attempt.usage,
    cache_write_input_tokens_reported: false,
  };
  assert.deepEqual(cost(legacy, 3), {
    knownUsd: 2,
    missing: 1,
    totalUsd: null,
  });
  assert.deepEqual(cost(partial, 3), {
    knownUsd: 2.1,
    missing: 1,
    totalUsd: null,
  });
  assert.deepEqual(cost(partial, 1), {
    knownUsd: 1.4,
    missing: 1,
    totalUsd: null,
  });
  assert.equal(cost(legacy, 2).totalUsd, 2);
  // Every input token is a known read or write.
  assert.equal(cost({ ...partial, input_tokens: 500_000 }, 3).totalUsd, 1.1);
  assert.equal(cost({ ...legacy, cache_write_input_tokens: 0 }, 3).totalUsd, 2);
  assert.equal(
    cost({ ...legacy, cache_write_tokens: cache_write_input_tokens }, 3)
      .totalUsd,
    2.1,
  );
  assert.equal(
    cost({ ...legacy, cache_write_input_tokens: 700_000 }, 3).knownUsd,
    null,
  );
  assert.deepEqual(
    cost({ coverage: "partial", knownUsage: attempt.usage }, 3),
    { knownUsd: 2.1, missing: 1, totalUsd: null },
  );
  assert.throws(() => cost(legacy, -1), /nonnegative/);
});

test("keep reconciled charges when a planned run stops before saving", () => {
  const result = compareCosts(
    [attempt],
    {
      usdPerMillion,
      chargedUsd: { "pair-1-baseline": 3 },
      chargesWithoutResultUsd: {
        "pair-2-baseline": 4,
        "pair-1-time-aware": 0,
      },
    },
    { pairs: 2 },
  );
  assert.deepEqual(result.baseline.actual, {
    knownUsd: 7,
    missing: 1,
    totalUsd: null,
  });
  assert.deepEqual(result.baseline.fixedPrice, {
    knownUsd: 2,
    missing: 1,
    totalUsd: null,
  });
  assert.equal(result.baseline.attempted, 1);
  assert.equal(result.baseline.failed, 0);
  assert.equal(result.baseline.missingResults, 1);
  assert.deepEqual(result["time-aware"].actual, {
    knownUsd: 0,
    missing: 2,
    totalUsd: null,
  });
});

test("only planned gaps accept charges without a result", () => {
  const prices = {
    usdPerMillion,
    chargesWithoutResultUsd: { "pair-2-baseline": 1 },
  };
  assert.throws(() => compareCosts([attempt], prices), /Unmatched charge/);
  for (const key of [
    "pair-1-baseline",
    "pair-3-baseline",
    "pair-02-baseline",
  ]) {
    assert.throws(
      () =>
        compareCosts(
          [attempt],
          { usdPerMillion, chargesWithoutResultUsd: { [key]: 1 } },
          { pairs: 2 },
        ),
      /Unmatched charge/,
    );
  }
  assert.throws(
    () =>
      compareCosts(
        [attempt],
        { usdPerMillion, chargedUsd: { "pair-2-baseline": 1 } },
        { pairs: 2 },
      ),
    /Unmatched charge/,
  );
});
