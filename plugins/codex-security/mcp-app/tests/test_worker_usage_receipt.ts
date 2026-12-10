import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const { workerUsageFields } = await importSource(
  "src/deep-scan/usage-receipt.ts",
);
const usage = { input_tokens: 10, cached_input_tokens: 2, output_tokens: 3 };

test("worker receipts distinguish defaulted, measured and legacy cache writes", () => {
  const zero = { cache_write_input_tokens: 0 };
  for (const [writes, defaulted, expected, reported] of [
    [{}, false, 0, false],
    [zero, true, 0, false],
    [zero, false, 0, undefined],
    [{ ...zero, input_tokens: 0, cached_input_tokens: 0 }, true, 0, undefined],
    [{ input_tokens: 0, cached_input_tokens: 0 }, false, 0, undefined],
    [{ ...zero, input_tokens: 2 }, true, 0, undefined],
    [
      { input_tokens: 2, cache_write_input_tokens_reported: false },
      false,
      0,
      undefined,
    ],
    [{ ...zero, cache_write_input_tokens_reported: true }, true, 0, undefined],
    [{ ...zero, cache_write_tokens: 0 }, true, 0, undefined],
    [{ cache_write_input_tokens: 4 }, true, 4, undefined],
    [{ ...zero, cache_write_tokens: 4 }, true, 4, undefined],
    [{ ...zero, cache_write_tokens: 8 }, true, 8, undefined],
    [{ ...zero, cache_write_tokens: 9 }, true, 0, false],
    [
      { cache_write_input_tokens: 4, cache_write_input_tokens_reported: false },
      true,
      4,
      false,
    ],
  ] as const) {
    const { usage: receipt } = workerUsageFields(
      { ...usage, ...writes },
      defaulted,
    );
    assert.equal(receipt.cache_write_input_tokens, expected);
    assert.equal(receipt.cache_write_input_tokens_reported, reported);
  }
});

test("a worker drops impossible usage before publishing its receipt", () => {
  assert.equal(
    workerUsageFields({ ...usage, cache_write_input_tokens: 9 }).usage,
    null,
  );
});
