import { expect, test } from "bun:test";
import { BatchCostPool } from "../src/batch-cost.js";

function cost(estimatedUsd: number) {
  return {
    model: "test",
    inputTokens: 1,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    outputTokens: 1,
    estimatedUsd,
  };
}

test("each share fits through the last attempt without funding an extra one", () => {
  for (const [total, slots, share] of [
    [1, 5, 0.2],
    [0.21, 3, 0.07],
    [1, 3, 1 / 3],
    // 1 / 11 rounds up, so eleven copies exceed the decimal budget.
    [1, 11, 0.0909090909090909],
  ] as const) {
    const pool = new BatchCostPool(total, slots);
    for (let index = 0; index < slots; index++) {
      const attempt = pool.tryReserve()!;
      expect(attempt.maxCostUsd).toBe(share);
      attempt.record(cost(share));
    }
    expect(pool.tryReserve()).toBeUndefined();
  }
});

test("upper budget overruns charge the upper estimate against the remaining pool", () => {
  const pool = new BatchCostPool(1, 2);
  const estimate = {
    ...cost(0.4),
    estimatedUsdRange: { min: 0.4, max: 0.75, context: "unknown" as const },
  };
  pool.tryReserve()!.record(estimate, "upper");
  expect(pool.tryReserve()!.maxCostUsd).toBe(0.25);
});

test("a rounding remainder after an overrun cannot fund another attempt", () => {
  const pool = new BatchCostPool(1, 100);
  const first = pool.tryReserve()!;
  first.record(cost(0.99));
  expect(pool.tryReserve()!.maxCostUsd).toBeCloseTo(0.01, 12);
  expect(pool.tryReserve()).toBeUndefined();
});

test("repeated reservations exhaust the pool even with fractional shares", () => {
  const pool = new BatchCostPool(1, 10_000);
  for (let i = 0; i < 9_999; i++) pool.tryReserve();
  expect(pool.tryReserve()!.maxCostUsd).toBeCloseTo(0.0001, 12);
  expect(pool.tryReserve()).toBeUndefined();
});

test("a real partial share survives repeated measurements and small budgets", () => {
  const pool = new BatchCostPool(1e-12, 10);
  const first = pool.tryReserve()!;
  first.record(cost(9.5e-13));
  first.record(cost(9.5e-13));
  expect(pool.tryReserve()!.maxCostUsd).toBeCloseTo(5e-14, 26);
  expect(pool.tryReserve()).toBeUndefined();
});

test("two measured overruns can exhaust a fractional budget", () => {
  const pool = new BatchCostPool(0.4, 43);
  pool.tryReserve()!.record(cost(0.29));
  pool.tryReserve()!.record(cost(0.11));
  expect(pool.tryReserve()).toBeUndefined();
});
