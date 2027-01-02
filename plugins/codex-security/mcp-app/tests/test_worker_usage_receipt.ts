import assert from "node:assert/strict";
import { test } from "node:test";
import { readCodexSessionTurn } from "../../scripts/codex_session.mjs";
import { normalizeTokenUsage } from "../src/token-usage.ts";
import { importSource } from "./import-module.ts";

const { workerTokenUsage } = await importSource(
  "src/deep-scan/usage-receipt.ts",
);
const usage = { input_tokens: 10, cached_input_tokens: 2, output_tokens: 3 };

test("session callbacks can receive a completion without token usage", async () => {
  async function* events(): AsyncGenerator<{
    type: "turn.completed";
    usage: typeof usage;
  }> {
    throw new TypeError("Cannot read cache_write_input_tokens of null");
  }
  let completions = 0;
  const result = await readCodexSessionTurn({
    thread: { id: "test" },
    events: events(),
    onEvent(event) {
      const expected: typeof event = { type: "turn.completed", usage: null };
      assert.deepEqual(event, expected);
      completions++;
    },
  });
  assert.equal(completions, 1);
  assert.equal(result.status, "completed");
  assert.equal(result.usage, null);
});

test("worker and SDK usage distinguish defaulted, measured and legacy cache writes", () => {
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
    const counters = { ...usage, ...writes };
    const receipt = defaulted
      ? normalizeTokenUsage(counters, true)
      : workerTokenUsage(counters);
    assert.ok(receipt);
    assert.equal(receipt.cache_write_input_tokens, expected);
    assert.equal(receipt.cache_write_input_tokens_reported, reported);
  }
});

test("a worker drops impossible usage before publishing its receipt", () => {
  assert.equal(
    workerTokenUsage({ ...usage, cache_write_input_tokens: 9 }),
    null,
  );
});
