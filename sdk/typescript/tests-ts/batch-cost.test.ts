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

test("a rounding remainder after an overrun cannot fund another attempt", () => {
  const pool = new BatchCostPool(1, 100);
  const first = pool.reserve();
  first.record(cost(0.99));
  expect(pool.reserve().maxCostUsd).toBeCloseTo(0.01, 12);
  expect(() => pool.reserve()).toThrow("cost limit is exhausted");
});

test("repeated reservations exhaust the pool even with fractional shares", () => {
  const pool = new BatchCostPool(1, 10_000);
  for (let i = 0; i < 9_999; i++) pool.reserve();
  expect(pool.reserve().maxCostUsd).toBeCloseTo(0.0001, 12);
  expect(() => pool.reserve()).toThrow("cost limit is exhausted");
});

test("a real partial share survives repeated measurements and small budgets", () => {
  const pool = new BatchCostPool(1e-12, 10);
  const first = pool.reserve();
  first.record(cost(9.5e-13));
  first.record(cost(9.5e-13));
  expect(pool.reserve().maxCostUsd).toBeCloseTo(5e-14, 26);
  expect(() => pool.reserve()).toThrow("cost limit is exhausted");
});

test("two measured overruns can exhaust a fractional budget", () => {
  const pool = new BatchCostPool(0.4, 43);
  pool.reserve().record(cost(0.29));
  pool.reserve().record(cost(0.11));
  expect(() => pool.reserve()).toThrow("cost limit is exhausted");
});
