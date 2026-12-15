import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import sessions from "./fixtures/expected/session-events.json" with { type: "json" };
import { sessionCases } from "./session-accounting-fixture.ts";

const { readRolloutUsage } = await importSource(
  "src/workbench/rollout-usage.ts",
);
const { timestamp, isoformat } = await importSource(
  "src/workbench/usage-values.ts",
);
const before = "2026-06-01T00:00:00Z",
  start = "2026-06-01T00:00:00.000001Z",
  after = "2026-06-01T00:00:00.000002Z";
const owner = "12345678-1234-7000-8000-000000000002";
const earlier = "12345678-1234-7000-8000-000000000001";
const later = "12345678-1234-7000-8000-000000000003";
const event = (type: string, payload: unknown, timestamp = start) =>
  JSON.stringify({ type, payload, timestamp }) + "\n";
const meta = event("session_meta", {
  id: owner,
  originator: "codex_security_deep_scan",
});
const fork = event("session_meta", {
  id: owner,
  source: { subagent: { thread_spawn: { parent_thread_id: "parent" } } },
});
const task = (turn_id: string, type = "task_started", time = start) =>
  event("event_msg", { type, turn_id }, time);

test("replayed receipts leave later counter-only turns unchanged", async () => {
  async function* events(replay: boolean) {
    yield Buffer.from(meta);
    yield Buffer.from(task("A"));
    yield Buffer.from(counter(usage(10, 3, 0)));
    yield Buffer.from(receipt("A"));
    yield Buffer.from(task("A", "task_complete"));
    yield Buffer.from(task("B"));
    if (replay) yield Buffer.from(receipt("A"));
    yield Buffer.from(
      counter({ ...usage(40, 3, 0), output_tokens: 4, total_tokens: 44 }),
    );
    yield Buffer.from(task("B", "task_complete"));
  }
  const options = {
    threadId: owner,
    startedAt: timestamp(start),
    isScanOwner: true,
    resumeOwner: false,
  };
  const baseline = await readRolloutUsage(events(false), options);
  assert.equal(baseline.tokens.totalTokens, 44);
  assert.equal(baseline.warnings.size, 0);
  assert.deepEqual(await readRolloutUsage(events(true), options), baseline);
});

function usage(
  input_tokens: number,
  cached_input_tokens?: number,
  cache_write_input_tokens?: number,
) {
  return {
    input_tokens,
    cached_input_tokens,
    cache_write_input_tokens,
    output_tokens: 2,
    total_tokens: input_tokens + 2,
  };
}
const counter = (total_token_usage: unknown, time = start) =>
  event(
    "event_msg",
    { type: "token_count", info: { total_token_usage } },
    time,
  );
const receipt = (
  turn_id: string,
  fields: Record<string, unknown> = {},
  time = start,
) =>
  event(
    "token_usage_record",
    {
      thread_id: owner,
      turn_id,
      response_id: turn_id,
      usage: usage(10, 3, 0),
      ...fields,
    },
    time,
  );

test("rollout ownership, response receipts and late legacy classifications match saved usage records", async () => {
  const cases: {
    lines: string[];
    parentThreadId?: string;
    completedTurnId?: string;
  }[] = [
    { lines: ["[]\n", task(later), counter(usage(10))] },
    { lines: [meta, task("outside", "task_started", after)] },
    { lines: [meta, task("missing"), task("missing", "task_complete")] },
    { lines: [fork], parentThreadId: "foreign" },
    {
      lines: [fork, task(later, "task_started", before)],
      parentThreadId: "parent",
    },
    {
      lines: [
        fork,
        task(earlier),
        counter(usage(100)),
        counter(usage(20)),
        task(later),
        counter(usage(130)),
        task(later, "task_complete"),
      ],
      parentThreadId: "parent",
    },
    {
      lines: [
        meta,
        task("turn"),
        receipt("turn"),
        receipt("turn"),
        event("compacted", {}),
        counter(usage(50)),
        task("turn", "turn_aborted"),
        "{\n",
        "{",
      ],
    },
    {
      lines: [
        meta,
        task("turn"),
        receipt("turn", { turn_token_usage: usage(30) }, after),
        task("turn", "task_complete", after),
        counter(usage(100)),
      ],
      completedTurnId: "turn",
    },
    {
      lines: [
        meta,
        task("unfinished"),
        task("resumed"),
        receipt("resumed", { thread_token_usage: usage(10, 3, 0) }),
        task("resumed", "task_complete"),
      ],
    },
    {
      lines: [
        meta,
        counter(usage(100), before),
        counter(usage(100, 50)),
        counter(usage(15, 5, 2)),
      ],
    },
    {
      lines: [
        meta,
        counter(usage(100, 80)),
        counter(usage(100, undefined, 50)),
        counter(usage(140, 80, 60)),
      ],
    },
    {
      lines: [
        meta,
        counter({ ...usage(100, 0, 0), cache_write_tokens: 20 }),
        counter(usage(140, 5)),
        event("compacted", {}),
      ],
    },
    {
      lines: [
        meta,
        event("event_msg", {
          type: "token_count",
          info: null,
          rate_limits: { primary: { used_percent: 1.5, window_minutes: 90 } },
        }),
        counter({ ...usage(100), cache_write_input_tokens: null }),
      ],
    },
  ];
  for (const first of [false, true])
    for (const second of [false, true])
      cases.push({
        lines: [
          meta,
          task("one"),
          counter(usage(10)),
          ...(first ? [receipt("one")] : []),
          task("two"),
          counter(usage(10, 2, 4)),
          ...(second ? [receipt("two")] : []),
          counter(usage(20, 2, 4)),
          task("one", "task_complete"),
          task("two", "task_complete"),
        ],
      });

  const time = "2026-06-01T00:00:00.000001+00:00";
  const empty = {
    inputTokens: 0,
    cachedInputTokens: 0,
    cacheWriteInputTokens: 0,
    outputTokens: 0,
    reasoningOutputTokens: 0,
    totalTokens: 0,
  };
  const ten = {
    ...empty,
    inputTokens: 10,
    cachedInputTokens: 3,
    outputTokens: 2,
    totalTokens: 12,
  };
  const unreported = { ...empty, cacheWriteInputTokensReported: false };
  const twenty = {
    ...unreported,
    inputTokens: 20,
    outputTokens: 2,
    totalTokens: 22,
  };
  const compacted = {
    ...unreported,
    inputTokens: 140,
    outputTokens: 2,
    totalTokens: 142,
  };
  const limit = {
    limitId: "codex",
    observedAt: time,
    primary: { usedPercent: 1.5, windowMinutes: 90, resetsAt: null },
    secondary: null,
  };
  const expected = [
    [empty, ["thread_identity_mismatch"], {}, null],
    [empty, [], {}, null],
    [empty, ["token_record_missing", "token_usage_unavailable"], {}, null],
    [empty, ["thread_identity_mismatch"], {}, null],
    [empty, ["thread_outside_scan_window"], {}, null],
    [{ ...unreported, inputTokens: 30, totalTokens: 30 }, [], {}, time],
    [
      ten,
      [
        "rollout_record_incomplete",
        "rollout_record_invalid",
        "turn_interrupted",
      ],
      {},
      time,
    ],
    [ten, ["token_record_incomplete"], {}, "2026-06-01T00:00:00.000002+00:00"],
    [ten, [], {}, time],
    [
      {
        ...unreported,
        inputTokens: 15,
        cachedInputTokens: 5,
        cacheWriteInputTokens: 2,
        outputTokens: 2,
        totalTokens: 17,
      },
      ["token_breakdown_unavailable"],
      {},
      time,
    ],
    [
      { ...compacted, cachedInputTokens: 80, cacheWriteInputTokens: 60 },
      ["token_breakdown_unavailable"],
      {},
      time,
    ],
    [
      { ...compacted, cachedInputTokens: 5, cacheWriteInputTokens: 20 },
      ["compaction_usage_unavailable"],
      {},
      time,
    ],
    [empty, ["token_record_invalid"], { codex: limit }, null],
    [
      { ...twenty, cachedInputTokens: 2, cacheWriteInputTokens: 4 },
      [],
      {},
      time,
    ],
    [
      {
        ...twenty,
        cachedInputTokens: 5,
        cacheWriteInputTokens: 4,
        outputTokens: 4,
        totalTokens: 24,
      },
      [],
      {},
      time,
    ],
    [{ ...twenty, cachedInputTokens: 3 }, [], {}, time],
    [
      {
        ...empty,
        inputTokens: 20,
        cachedInputTokens: 6,
        outputTokens: 4,
        totalTokens: 24,
      },
      [],
      {},
      time,
    ],
  ];
  assert.equal(cases.length, expected.length);
  for (const [index, { lines, ...options }] of cases.entries()) {
    async function* source() {
      for (const line of lines) yield Buffer.from(line);
    }
    const result = await readRolloutUsage(source(), {
      threadId: owner,
      startedAt: timestamp(start),
      completedAt: timestamp(start),
      isScanOwner: true,
      resumeOwner: true,
      ...options,
    });
    assert.deepEqual(
      [
        result.tokens,
        [...result.warnings].sort(),
        Object.fromEntries(result.rateLimits),
        result.tokensUpdatedAt === undefined
          ? null
          : isoformat(result.tokensUpdatedAt),
      ],
      expected[index],
      `case ${index}`,
    );
  }
});

test("finalization ranks token corrections, coverage, allowances and stored costs independently", async () => {
  const { mergeScanUsageFields } = await importSource(
    "src/workbench/usage-merge.ts",
  );
  const cost = {
    inputTokens: 10,
    cachedInputTokens: 3,
    cacheWriteInputTokens: 2,
    outputTokens: 2,
  };
  const reading = (observedAt: string, cachedInputTokens: number) => ({
    ...cost,
    cachedInputTokens,
    totalTokens: 12,
    coverage: "complete",
    coverageScope: ["owner", "child"],
    observedAt,
    tokensUpdatedAt: observedAt,
    byRole: { parent: { cachedInputTokens } },
    accountRateLimits: [
      {
        limitId: "codex",
        primary: { usedPercent: cachedInputTokens },
        observedAt,
      },
    ],
  });
  const old = reading("2026-06-01T01:00:00.000000001+01:00", 0);
  const current = reading("2026-06-01T00:00:00.000000002Z", 3);
  const stored = { usage: old, cost, costObservedAt: before };
  const partial = {
    ...old,
    coverage: "partial",
    missingThreadCount: 1,
    warnings: ["rollout_unavailable"],
    completion: { finalized: false },
  };
  const cases = [
    // A stopped scan can have both an older price and a new SDK receipt.
    [
      stored,
      { cost: { ...cost, outputTokens: 10 }, usage: old },
      { usage: current },
    ],
    [
      { cost },
      { cost: { ...cost, outputTokens: 10 }, usage: partial },
      { usage: { coverage: "unavailable" } },
    ],
    [
      { ...stored, usage: current },
      { usage: { ...old, observedAt: after }, cost },
      { usage: { ...old, tokensUpdatedAt: undefined } },
    ],
    [stored, { usage: current }],
    [{ ...stored, usage: current }, { usage: { ...old, observedAt: after } }],
    [
      stored,
      {
        usage: {
          ...current,
          coverageScope: ["owner"],
          inputTokens: 8,
          totalTokens: 10,
        },
      },
    ],
    [{ ...stored, usage: partial }, { usage: current }],
    [{ usage: { ...partial, coverageScope: null } }, { usage: current }],
    [
      { usage: current },
      { usage: { ...old, observedAt: after, tokensObservedAt: before } },
    ],
    [
      { ...stored, usage: current, costObservedAt: null },
      { usage: { ...old, cacheWriteInputTokensReported: false } },
    ],
    [
      { ...stored, usage: current },
      {
        usage: { ...current, warnings: ["cost_estimate_covers_earlier_usage"] },
      },
    ],
    [
      { usage: { coverage: "unavailable" }, cost },
      {
        usage: {
          ...current,
          cacheWriteInputTokens: 0,
          cacheWriteInputTokensReported: false,
        },
      },
    ],
  ];
  const observed = "2026-06-01T00:00:00.000000002Z";
  const earlier = "2026-06-01T01:00:00.000000001+01:00";
  const price = {
    inputTokens: 10,
    cachedInputTokens: 3,
    cacheWriteInputTokens: 2,
    outputTokens: 2,
  };
  const measured = {
    ...price,
    totalTokens: 12,
    coverage: "complete",
    observedAt: observed,
    tokensUpdatedAt: observed,
    accountRateLimits: [
      { limitId: "codex", primary: { usedPercent: 3 }, observedAt: observed },
    ],
  };
  const scoped = { ...measured, coverageScope: ["child", "owner"] };
  const latest = { ...scoped, byRole: { parent: { cachedInputTokens: 3 } } };
  const complete = { usage: latest, cost: price, costObservedAt: before };
  const corrected = {
    ...scoped,
    observedAt: after,
    tokensObservedAt: observed,
  };
  const unavailable = {
    ...measured,
    coverage: "partial",
    missingThreadCount: 1,
    warnings: ["rollout_unavailable"],
    completion: { finalized: false },
  };
  const expected = [
    complete,
    {
      usage: {
        ...unavailable,
        cachedInputTokens: 0,
        observedAt: earlier,
        tokensUpdatedAt: earlier,
        byRole: { parent: { cachedInputTokens: 0 } },
        coverageScope: ["owner", "child"],
        accountRateLimits: [
          {
            limitId: "codex",
            primary: { usedPercent: 0 },
            observedAt: earlier,
          },
        ],
        warnings: ["cost_estimate_covers_earlier_usage", "rollout_unavailable"],
      },
      cost: { ...price, outputTokens: 10 },
      costObservedAt: earlier,
    },
    { usage: corrected, cost: price, costObservedAt: after },
    complete,
    { ...complete, usage: corrected },
    {
      ...complete,
      usage: {
        ...scoped,
        coverage: "partial",
        cachedInputTokens: 0,
        tokensUpdatedAt: earlier,
        tokensObservedAt: earlier,
        missingThreadCount: 0,
        warnings: [
          "cost_estimate_covers_earlier_usage",
          "usage_scope_incomplete",
        ],
      },
    },
    complete,
    { usage: { ...unavailable, byRole: latest.byRole } },
    { usage: corrected },
    { usage: latest, cost: price },
    complete,
    {
      usage: {
        ...latest,
        cacheWriteInputTokens: 0,
        cacheWriteInputTokensReported: false,
        coverageScope: ["owner", "child"],
      },
      cost: price,
    },
  ];
  assert.deepEqual(
    cases.map(([stored, observed, last]) =>
      last
        ? mergeScanUsageFields(stored, last, observed)
        : mergeScanUsageFields(stored, observed),
    ),
    expected,
  );
});

test("stored costs validate measured roles, coverage and completion", async () => {
  const { encodeScanCost } = await importSource("src/workbench/usage-merge.ts");
  const counts = {
    inputTokens: 10,
    outputTokens: 1,
    cacheWriteInputTokens: 3,
    cachedInputTokens: 2,
  };
  const cost = {
    ...counts,
    model: "test",
    estimatedUsd: 0.2,
    extra: { pricing: "revision" },
  };
  const parent = {
    ...counts,
    threadCount: 1,
    reasoningOutputTokens: 0,
    totalTokens: 11,
  };
  const workers = Object.fromEntries(
    Object.keys(parent).map((key) => [key, 0]),
  );
  const usage = {
    ...parent,
    byRole: { parent, workers },
    coverage: "complete",
    source: "codex_runtime",
  };
  const completion = { threadId: "t", turnId: "u", finalized: false };
  const valid = [
    { usage, cost, costObservedAt: start },
    {
      usage: {
        source: "codex_rollout",
        coverage: "unavailable",
        threadCount: 0,
      },
    },
    {
      usage: {
        ...usage,
        completion,
        coverage: "partial",
        missingThreadCount: 1,
      },
    },
    { usage: { ...usage, warnings: ["cost_estimate_covers_earlier_usage"] } },
  ];
  const invalid = [
    { usage, costObservedAt: start },
    { usage, cost: { ...cost, cachedInputTokens: 8 } },
    ...[
      { completion },
      { coverage: "partial" },
      { inputTokens: 11 },
      { extra: true },
      { coverageScope: ["t", "t"] },
      { window: { startedAt: after, endedAt: start } },
      { accountRateLimits: [{ limitId: "codex" }] },
      { cacheWriteInputTokensReported: 1 },
      { threadCount: 1.5 },
      { coverage: "unavailable" },
    ].map((overrides) => ({ usage: { ...usage, ...overrides } })),
  ];
  for (const fields of valid)
    assert.deepEqual(
      JSON.parse(encodeScanCost(structuredClone(fields))),
      fields,
    );
  for (const fields of invalid)
    assert.throws(() => encodeScanCost(fields), {
      message: "Scan cost includes invalid measured token usage.",
    });
});

// Raw JSONL preserves the exact numeric spellings and incomplete final lines.
// Reused records share a table so each case specifies only the event sequence.
for (const { name, options, records, expected } of sessionCases) {
  test("session accounting " + name, async () => {
    async function* source() {
      for (const index of records) yield Buffer.from(sessions.records[index]);
    }
    const result = await readRolloutUsage(source(), {
      ...options,
      startedAt: timestamp(options.startedAt),
      completedAt: timestamp(options.completedAt),
    });
    assert.deepEqual(
      {
        tokens: result.tokens,
        warnings: [...result.warnings].sort(),
        updated:
          result.tokensUpdatedAt === undefined
            ? null
            : isoformat(result.tokensUpdatedAt),
        rates: Object.fromEntries(result.rateLimits),
      },
      expected,
    );
  });
}

test("usage counters retain their JSON spelling across Unicode encodings", async () => {
  const { parseUsageJson } = await importSource(
    "src/workbench/usage-values.ts",
  );
  const text =
    '{"input_tokens":3,"output_tokens":2.0,"total_tokens":5e0,"label":"é"}';
  const expected = {
    input_tokens: 3,
    output_tokens: null,
    total_tokens: null,
    label: "é",
  };
  const utf32 = Buffer.alloc(4 * (text.length + 1));
  [...("\ufeff" + text)].forEach((char, i) =>
    utf32.writeUInt32LE(char.codePointAt(0)!, i * 4),
  );
  for (const line of [
    Buffer.from(text),
    Buffer.from("\ufeff" + text),
    Buffer.from(text, "utf16le"),
    Buffer.from("\ufeff" + text, "utf16le").swap16(),
    utf32,
    Buffer.from(utf32).swap32(),
  ])
    assert.deepEqual(parseUsageJson(line), expected);
  assert.throws(
    () => parseUsageJson('{"threadCount":1.0}', true),
    /invalid measured token usage/,
  );
  assert.throws(() => parseUsageJson(utf32.subarray(0, -1)), SyntaxError);
});
