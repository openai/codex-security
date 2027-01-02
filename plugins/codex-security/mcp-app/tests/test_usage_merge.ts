import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";

const {
  mergeScanUsageFields: merge,
  encodeScanCost,
  parseScanCost,
} = await importSource("src/workbench/usage-merge.ts");
const counts = (inputTokens: number, outputTokens = 0) => ({
  inputTokens,
  cachedInputTokens: 0,
  cacheWriteInputTokens: 0,
  outputTokens,
  reasoningOutputTokens: 0,
  totalTokens: inputTokens + outputTokens,
});
function scoped(
  threads: readonly string[],
  seconds: number,
  input: number,
  output = 0,
) {
  return {
    coverage: "complete",
    coverageScope: threads.map((id) => "thread:" + id),
    threadCount: threads.length,
    source: seconds === 1 ? "codex_rollout" : "codex_runtime",
    observedAt: "2026-01-01T00:00:0" + seconds + "Z",
    ...counts(input, output),
  };
}

test("replaying a partial cache count preserves the stronger lower bound", () => {
  const reading = (seconds: number, writes: number, reported = false) => ({
    usage: {
      ...scoped(["owner", "worker"], seconds, 250),
      cacheWriteInputTokens: writes,
      cacheWriteInputTokensReported: reported,
    },
  });
  const sdk = reading(0, 15);
  const rollout = reading(1, 0);
  const merged = merge(sdk, rollout);
  assert.equal(merged.usage.cacheWriteInputTokens, 15);
  assert.equal(merged.usage.cacheWriteInputTokensReported, false);
  assert.deepEqual(merge(rollout, sdk), merged);
  const saved = parseScanCost(encodeScanCost(merged));
  assert.deepEqual(merge(saved, rollout), merged);
  assert.equal(merge(saved, reading(2, 20)).usage.cacheWriteInputTokens, 20);
  assert.equal(
    merge(saved, reading(2, 0, true)).usage.cacheWriteInputTokens,
    0,
  );
  const changed = reading(2, 0);
  changed.usage.cachedInputTokens = 240;
  assert.equal(merge(saved, changed).usage.cachedInputTokens, 240);
  const stale = reading(0, 0);
  stale.usage.cachedInputTokens = 240;
  const restored = merge(reading(1, 15), stale, reading(2, 0));
  assert.equal(restored.usage.cacheWriteInputTokens, 15);
});

test("a missing worker receipt retains the saved cache writes by role", () => {
  const measured = (second: number, writes: number) => ({
    ...scoped(["owner", "worker"], second, 250),
    cacheWriteInputTokens: writes,
    cacheWriteInputTokensReported: false,
    byRole: {
      parent: { threadCount: 1, ...counts(100) },
      workers: {
        threadCount: 1,
        ...counts(150),
        cacheWriteInputTokens: writes,
        cacheWriteInputTokensReported: false,
      },
    },
  });
  const initial = measured(1, 15);
  initial.coverageScope.push("worker-attempt:first");
  initial.coverageScope.reverse();
  const replay = { usage: measured(2, 0) };
  const saved = merge({ usage: initial }, replay);
  assert.equal(saved.usage.coverage, "partial");
  assert.deepEqual(saved.usage.warnings, ["usage_scope_incomplete"]);
  assert.deepEqual(saved.usage.byRole, initial.byRole);
  assert.deepEqual(merge(parseScanCost(encodeScanCost(saved)), replay), saved);
  // An exact receipt, even an explicit zero, is stronger than an omission.
  for (const writes of [0, 15]) {
    const exact = measured(1, writes);
    exact.cacheWriteInputTokensReported =
      exact.byRole.workers.cacheWriteInputTokensReported = true;
    const retained = merge({ usage: exact }, replay);
    assert.deepEqual(retained.usage.byRole, exact.byRole);
    const changed = measured(3, 0);
    changed.cachedInputTokens = changed.byRole.workers.cachedInputTokens = 1;
    assert.ok(!("byRole" in merge({ usage: exact }, { usage: changed }).usage));
  }
  const shifted = measured(3, 0);
  Object.assign(shifted.byRole.parent, counts(200));
  Object.assign(shifted.byRole.workers, counts(50));
  assert.ok(!("byRole" in merge(saved, { usage: shifted }).usage));
  const other = measured(3, 0);
  other.coverageScope = ["thread:owner", "thread:other"];
  assert.ok(!("byRole" in merge(saved, { usage: other }).usage));
});

for (const [input, output, roles] of [
  [21, 8, true],
  [37, 8, true],
  [20, 9, true],
  [21, 8, false],
] as const) {
  test(
    "latest thread coverage retains accurate role totals for " +
      [input, output, roles].join("/"),
    () => {
      const previous = {
        usage: {
          ...scoped(["parent"], 0, input, output),
          byRole: {
            parent: { threadCount: 1, ...counts(input, output) },
            workers: { threadCount: 0, ...counts(0) },
          },
        },
      };
      const observed = {
        usage: {
          ...scoped(["parent", "worker"], 1, 21, 8),
          cacheWriteInputTokensReported: false,
          ...(roles
            ? {
                byRole: {
                  parent: {
                    threadCount: 1,
                    ...counts(21, 8),
                    cacheWriteInputTokensReported: false,
                  },
                  workers: { threadCount: 1, ...counts(0) },
                },
              }
            : { source: "codex_runtime" }),
        },
      };
      const merged = merge(previous, observed);
      const { usage } = merged;
      assert.equal(usage.threadCount, 2);
      assert.equal(usage.coverage, "complete");
      assert.deepEqual(usage.coverageScope, observed.usage.coverageScope);
      assert.equal(usage.observedAt, observed.usage.observedAt);
      for (const [key, value] of Object.entries(counts(input, output)))
        assert.equal(usage[key], value);
      if (roles && input === 21 && output === 8) {
        assert.ok("byRole" in observed.usage);
        assert.deepEqual(usage.byRole, observed.usage.byRole);
      } else assert.ok(!("byRole" in usage));
      assert.deepEqual(parseScanCost(JSON.stringify(merged)), merged);
      assert.deepEqual(merge(observed, previous), merged);
      assert.deepEqual(merge(merged, previous), merged);
    },
  );
}

for (const [before, initial, after, next, combined] of [
  [["parent", "validation"], 1000, ["parent", "worker"], 1200, 1400],
  [["parent", "validation"], 1000, ["parent"], 1200, 1400],
  [["parent", "validation", "worker"], 1010, ["parent", "worker"], 910, 1110],
  [["validation"], 200, ["parent"], 800, 1000],
] as const) {
  test(
    "partial scope remains visible when " +
      before.join(",") +
      " changes to " +
      after.join(","),
    () => {
      const previous = { usage: scoped(before, 0, initial) };
      const observed = { usage: scoped(after, 1, next) };
      const partial = merge(previous, observed);
      const all = [...new Set([...before, ...after])].sort();
      assert.equal(partial.usage.totalTokens, Math.max(initial, next));
      assert.equal(partial.usage.coverage, "partial");
      assert.deepEqual(partial.usage.warnings, ["usage_scope_incomplete"]);
      assert.deepEqual(
        partial.usage.coverageScope,
        all.map((id) => "thread:" + id),
      );
      assert.equal(partial.usage.observedAt, observed.usage.observedAt);
      assert.equal(partial.usage.threadCount, after.length);
      assert.deepEqual(merge(observed, previous), partial);
      assert.deepEqual(merge(partial, previous), partial);
      const complete = { usage: scoped(all, 2, combined) };
      assert.deepEqual(merge(partial, complete), complete);
      assert.deepEqual(merge(complete, partial), complete);
      assert.deepEqual(merge(complete, observed), complete);
    },
  );
}

test("unscoped observations cannot erase known or unknown gaps", () => {
  const partial = {
    coverage: "partial",
    source: "codex_runtime",
    threadCount: 1,
    missingThreadCount: 1,
    ...counts(40, 5),
  };
  const complete = {
    coverage: "complete",
    source: "codex_runtime",
    threadCount: 2,
    ...counts(50, 8),
  };
  const { usage } = merge(
    { usage: partial },
    {
      usage: {
        ...complete,
        source: "codex_rollout",
        threadCount: 1,
        coverageScope: ["thread:scan-parent"],
      },
    },
  );
  assert.equal(usage.coverage, "partial");
  assert.equal(usage.totalTokens, 58);
  assert.equal(usage.missingThreadCount, 1);
  assert.ok(!("coverageScope" in usage));
  const coverageScope = ["thread:scan-parent", "thread:missing-worker"];
  const merged = merge(
    { usage: { ...partial, coverageScope } },
    { usage: complete },
  );
  assert.equal(merged.usage.coverage, "partial");
  assert.deepEqual(merged.usage.coverageScope, coverageScope);
  const resolved = merge(merged, { usage: { ...complete, coverageScope } });
  assert.equal(resolved.usage.coverage, "complete");
  assert.ok(!resolved.usage.missingThreadCount);
});

test("merged diagnostics can exceed the input limit without losing the estimate", () => {
  const cost = { model: "m", ...counts(10), estimatedUsd: 0.02 };
  const observedAt = "2026-01-01T00:00:01Z";
  const receipt = (warnings: string[]) =>
    parseScanCost(
      JSON.stringify({
        usage: {
          ...counts(10),
          threadCount: 1,
          coverage: "partial",
          source: "codex_runtime",
          warnings,
          observedAt,
        },
        cost,
      }),
    );
  const codes = Array.from({ length: 32 }, (_, index) => "warning_" + index);
  assert.throws(() => receipt([...codes, "extra"]));
  assert.throws(() => receipt(["extra", "extra"]));
  const merged = merge(receipt(codes), receipt([codes[0], "extra"]));
  const saved = JSON.parse(encodeScanCost(merged));
  assert.deepEqual(saved.usage.warnings, [...codes, "extra"].sort());
  assert.equal(saved.usage.inputTokens, 10);
  assert.deepEqual(saved.cost, cost);
  assert.equal(saved.costObservedAt, observedAt);
  saved.usage.warnings.push("turn_in_progress");
  assert.deepEqual(JSON.parse(encodeScanCost(saved)), saved);
  saved.usage.warnings.push("extra");
  assert.throws(() => encodeScanCost(saved));
});
