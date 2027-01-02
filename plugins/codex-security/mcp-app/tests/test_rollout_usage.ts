import assert from "node:assert/strict";
import { test } from "node:test";
import { importSource } from "./import-module.ts";
import sessions from "./fixtures/expected/session-events.json" with { type: "json" };
import { sessionCases } from "./session-accounting-fixture.ts";

const { readRolloutUsage } = await importSource(
  "src/workbench/rollout-usage.ts",
);
const { mergeScanUsageFields, encodeScanCost } = await importSource(
  "src/workbench/usage-merge.ts",
);
const { timestamp, isoformat, parseUsageJson } = await importSource(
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

async function readUsage(
  lines: string[],
  options: (typeof sessionCases)[number]["options"] & { isScanOwner?: boolean },
) {
  async function* source() {
    for (const line of lines) yield Buffer.from(line);
  }
  const result = await readRolloutUsage(source(), {
    ...options,
    startedAt: timestamp(options.startedAt),
    completedAt: timestamp(options.completedAt),
  });
  return {
    tokens: result.tokens,
    warnings: [...result.warnings].sort(),
    updated:
      result.tokensUpdatedAt === undefined
        ? null
        : isoformat(result.tokensUpdatedAt),
    rates: Object.fromEntries(result.rateLimits),
  };
}

test("rollout ownership, response receipts and late legacy classifications match saved usage records", async () => {
  const time = "2026-06-01T00:00:00.000001+00:00";
  function tokens(
    inputTokens: number,
    outputTokens: number,
    totalTokens: number,
    cachedInputTokens = 0,
    cacheWriteInputTokens = 0,
  ) {
    return {
      inputTokens,
      outputTokens,
      totalTokens,
      cachedInputTokens,
      cacheWriteInputTokens,
      reasoningOutputTokens: 0,
    };
  }
  const empty = tokens(0, 0, 0);
  const ten = tokens(10, 2, 12, 3);
  const unreported = (value: typeof empty) => ({
    ...value,
    cacheWriteInputTokensReported: false,
  });
  const limit = {
    limitId: "codex",
    observedAt: time,
    primary: { usedPercent: 1.5, windowMinutes: 90, resetsAt: null },
    secondary: null,
  };
  async function check(
    lines: string[],
    expected: typeof empty,
    warnings: string[] = [],
    {
      updated = expected === empty ? null : time,
      rates = {},
      ...options
    }: {
      updated?: string | null;
      rates?: object;
      parentThreadId?: string;
      completedTurnId?: string;
    } = {},
  ) {
    const result = await readUsage(lines, {
      threadId: owner,
      startedAt: start,
      completedAt: start,
      isScanOwner: true,
      resumeOwner: true,
      ...options,
    });
    assert.deepEqual(result, { tokens: expected, warnings, updated, rates });
  }
  const turn = (id: string, events: string[], time = start) => [
    task(id, "task_started", time),
    ...events,
    task(id, "task_complete", time),
  ];
  // A receipt-only turn contributes to the next cumulative counter even
  // when the scan window begins after the response.
  const first = usage(10, 3, 2);
  const second = { ...usage(40, 8, 7), output_tokens: 4, total_tokens: 44 };
  for (const time of [start, before]) {
    await check(
      [
        meta,
        ...turn("one", [receipt("one", { usage: first }, time)], time),
        ...turn("two", [counter(second)]),
      ],
      time === start ? tokens(40, 4, 44, 8, 7) : tokens(30, 2, 32, 5, 5),
    );
  }
  await check(
    [
      meta,
      ...turn("one", [receipt("one", { usage: usage(10) }, before)], before),
      ...turn("two", [counter(second)]),
    ],
    unreported(tokens(30, 2, 32, 8, 7)),
    ["token_breakdown_unavailable"],
  );

  const freshCounter = (fresh: typeof first) =>
    event("event_msg", {
      type: "token_count",
      info: { total_token_usage: fresh, last_token_usage: fresh },
    });
  // A fresh counter can equal or exceed the previous response after a reset.
  for (const [fresh, expected] of [
    [first, tokens(20, 4, 24, 6, 4)],
    [second, tokens(50, 6, 56, 11, 9)],
  ] as const) {
    await check(
      [
        meta,
        ...turn("one", [receipt("one", { usage: first })]),
        ...turn("two", [freshCounter(fresh)]),
      ],
      expected,
    );
  }

  // An earlier counter may also predate the reset. The latest response
  // alone accounts for the entire new total.
  for (const time of [start, before]) {
    const earlier = usage(30, 5, 5);
    await check(
      [
        meta,
        ...turn("earlier", [counter(earlier, time)], time),
        ...turn("one", [receipt("one", { usage: first })]),
        ...turn("two", [freshCounter(second)]),
      ],
      time === start ? tokens(80, 8, 88, 16, 14) : tokens(50, 6, 56, 11, 9),
    );
  }

  // A worker's last response may never get a matching legacy counter.
  const inherited = usage(100, 20, 0);
  const paired = { ...usage(110, 23, 2), output_tokens: 4, total_tokens: 114 };
  const continuation = {
    ...usage(30, 8, 4),
    output_tokens: 4,
    total_tokens: 34,
  };
  const tail = (turn: string, thread_token_usage = continuation) =>
    receipt(turn, {
      response_id: "tail",
      usage: usage(20, 5, 2),
      thread_token_usage,
    });
  const next = { ...usage(140, 29, 5), output_tokens: 8, total_tokens: 148 };
  const pairedReceipt = receipt(later, { usage: first });
  const prefix = [pairedReceipt, counter(paired)];
  for (const events of [
    [...prefix, tail(later), tail(later)],
    [...prefix.toReversed(), tail(later)],
    [pairedReceipt, tail(later), counter(paired)],
    [...prefix, tail(later), counter(paired)],
  ]) {
    await check(
      [
        fork,
        counter(inherited),
        ...turn(later, events),
        ...turn("next", [counter(next)]),
      ],
      tokens(40, 6, 46, 9, 5),
      [],
      { parentThreadId: "parent" },
    );
  }

  // Both receipts count, but the earlier turn cannot supply the prefix
  // of the later turn's snapshot even when the token counts match.
  const late = receipt(earlier, { usage: first });
  const mixed = [
    late,
    receipt(later, {
      usage: first,
      turn_token_usage: first,
      thread_token_usage: {
        ...usage(20, 6, 4),
        output_tokens: 4,
        total_tokens: 24,
      },
    }),
  ];
  for (const events of [
    mixed,
    mixed.toReversed(),
    // A late receipt also cannot hide a genuine same-turn prefix or
    // undo the adjustment once the matching tail has arrived.
    [pairedReceipt, late, tail(later)],
    [pairedReceipt, tail(later), late],
  ]) {
    await check(
      [
        fork,
        counter(inherited),
        ...turn(later, [counter(paired), ...events]),
        ...turn("next", [counter(next)]),
      ],
      tokens(50, 8, 58, 12, 7),
      [],
      { parentThreadId: "parent" },
    );
  }

  // A late response from another turn or a thread reset cannot extend
  // this snapshot. The following counter still adds its entire delta.
  for (const other of [tail(earlier), tail(later, usage(20, 5, 2))]) {
    await check(
      [
        fork,
        counter(inherited),
        ...turn(later, [...prefix, other]),
        ...turn("next", [counter(next)]),
      ],
      tokens(60, 8, 68, 14, 7),
      [],
      { parentThreadId: "parent" },
    );
  }

  // A late confirmation of a billed turn must not displace the next one.
  await check(
    [
      meta,
      ...turn("one", [counter(first)]),
      ...turn("two", [counter(second), receipt("one", { usage: first })]),
    ],
    tokens(40, 4, 44, 8, 7),
  );

  // The same counter can accompany a known response replay on restart.
  const original = receipt("one", { usage: first });
  const replay = [original, freshCounter(first)];
  // A replay from another turn cannot suppress a fresh counter of equal size.
  await check(
    [meta, ...turn("one", [original]), ...turn("two", replay)],
    tokens(20, 4, 24, 6, 4),
  );
  await check(
    [
      meta,
      ...turn("one", [counter(first), original]),
      ...turn("two", [original, counter(second)]),
    ],
    tokens(40, 4, 44, 8, 7),
  );
  for (const events of [replay, replay.toReversed()]) {
    await check(
      [meta, task("one"), original, ...turn("one", events)],
      tokens(10, 2, 12, 3, 2),
    );
  }
  await check(
    [
      meta,
      task("one"),
      original,
      counter(first),
      ...turn("one", [
        original,
        counter({ ...usage(20, 6, 4), output_tokens: 4, total_tokens: 24 }),
      ]),
    ],
    tokens(20, 4, 24, 6, 4),
  );

  // After a reset, omitted reads may no longer fit alongside reported writes.
  await check(
    [
      meta,
      ...turn("one", [receipt("one", { usage: usage(10, 8, 0) })]),
      ...turn("two", [
        counter(usage(20, undefined, 15)),
        receipt("two", { usage: usage(20, 0, 15) }),
      ]),
      ...turn("three", [
        counter({ ...usage(30, 0, 15), output_tokens: 4, total_tokens: 34 }),
      ]),
    ],
    tokens(40, 6, 46, 8, 15),
  );

  // Counter resets and compaction can make thread totals diverge.
  const pair = [
    counter(first),
    receipt("two", {
      usage: first,
      thread_token_usage: {
        ...usage(50, 11, 9),
        output_tokens: 6,
        total_tokens: 56,
      },
    }),
  ];
  for (const events of [pair, pair.toReversed()]) {
    await check(
      [
        meta,
        ...turn("one", [counter(second)]),
        ...turn("two", events),
        ...turn("three", [counter(second)]),
      ],
      tokens(80, 8, 88, 16, 14),
    );
  }
  // Compaction preserves real counters but invalidates earlier inferences.
  for (const [initial, expected] of [
    [counter(first), tokens(50, 6, 56, 11, 9)],
    [receipt("one", { usage: first }), tokens(60, 8, 68, 14, 11)],
  ] as const) {
    await check(
      [
        meta,
        ...turn("one", [initial]),
        ...turn("two", [
          receipt("two", { usage: first }),
          event("compacted", { compaction_response_id: "two" }),
        ]),
        ...turn("three", [counter(second)]),
      ],
      expected,
    );
  }
  await check(
    [
      meta,
      ...turn("one", [receipt("one", { usage: second })]),
      ...turn("two", [counter(first)]),
    ],
    tokens(50, 6, 56, 11, 9),
  );

  await check(["[]\n", task(later), counter(usage(10))], empty, [
    "thread_identity_mismatch",
  ]);
  await check([meta, task("outside", "task_started", after)], empty);
  await check(
    [meta, task("missing"), task("missing", "task_complete")],
    empty,
    ["token_record_missing", "token_usage_unavailable"],
  );
  await check([fork], empty, ["thread_identity_mismatch"], {
    parentThreadId: "foreign",
  });
  await check(
    [fork, task(later, "task_started", before)],
    empty,
    ["thread_outside_scan_window"],
    { parentThreadId: "parent" },
  );
  await check(
    [
      fork,
      task(earlier),
      counter(usage(100)),
      counter(usage(20)),
      task(later),
      counter(usage(130)),
      task(later, "task_complete"),
    ],
    unreported(tokens(30, 0, 30)),
    [],
    { parentThreadId: "parent" },
  );
  await check(
    [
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
    ten,
    ["rollout_record_incomplete", "rollout_record_invalid", "turn_interrupted"],
  );
  await check(
    [
      meta,
      task("turn"),
      receipt("turn", { turn_token_usage: usage(30) }, after),
      task("turn", "task_complete", after),
      counter(usage(100)),
    ],
    ten,
    ["token_record_incomplete"],
    { completedTurnId: "turn", updated: "2026-06-01T00:00:00.000002+00:00" },
  );
  await check(
    [
      meta,
      task("unfinished"),
      task("resumed"),
      receipt("resumed", { thread_token_usage: usage(10, 3, 0) }),
      task("resumed", "task_complete"),
    ],
    ten,
  );
  await check(
    [
      meta,
      counter(usage(100), before),
      counter(usage(100, 50)),
      counter(usage(15, 5, 2)),
    ],
    unreported(tokens(15, 2, 17, 5, 2)),
    ["token_breakdown_unavailable"],
  );
  await check(
    [
      meta,
      counter(usage(100, 80)),
      counter(usage(100, undefined, 50)),
      counter(usage(140, 80, 60)),
    ],
    unreported(tokens(140, 2, 142, 80, 60)),
    ["token_breakdown_unavailable"],
  );
  await check(
    [
      meta,
      counter({ ...usage(100, 0, 0), cache_write_tokens: 20 }),
      counter(usage(140, 5)),
      event("compacted", {}),
    ],
    unreported(tokens(140, 2, 142, 5, 20)),
    ["compaction_usage_unavailable"],
  );
  await check(
    [
      meta,
      event("event_msg", {
        type: "token_count",
        info: null,
        rate_limits: { primary: { used_percent: 1.5, window_minutes: 90 } },
      }),
      counter({ ...usage(100), cache_write_input_tokens: null }),
    ],
    empty,
    ["token_record_invalid"],
    { rates: { codex: limit } },
  );
  // The saved cache-refinement cases receive the correction before the
  // second receipt. A later correction must not revise the first turn.
  await check(
    [
      meta,
      ...turn("one", [counter(usage(10))]),
      ...turn("two", [
        receipt("two"),
        counter(usage(10, 2, 4)),
        counter(usage(20, 2, 4)),
      ]),
    ],
    unreported(tokens(20, 4, 24, 3)),
  );
});

test("finalization ranks token corrections, coverage, allowances and stored costs independently", () => {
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
  const earlier = old.observedAt;
  const price = structuredClone(cost);
  const { byRole, coverageScope, ...measured } = structuredClone(current);
  const scoped = { ...measured, coverageScope: ["child", "owner"] };
  const latest = { ...scoped, byRole };
  const complete = { usage: latest, cost: price, costObservedAt: before };
  const corrected = {
    ...scoped,
    observedAt: after,
    tokensObservedAt: current.observedAt,
  };
  const unavailable = {
    ...measured,
    coverage: "partial",
    missingThreadCount: 1,
    warnings: ["rollout_unavailable"],
    completion: { finalized: false },
  };

  function check(
    expected: object,
    ...readings: Parameters<typeof mergeScanUsageFields>
  ) {
    assert.deepEqual(mergeScanUsageFields(...readings), expected);
  }

  // A stopped scan can have both an older price and a new SDK receipt.
  check(
    complete,
    stored,
    { usage: current },
    { cost: { ...cost, outputTokens: 10 }, usage: old },
  );
  check(
    {
      usage: {
        ...structuredClone(partial),
        warnings: ["cost_estimate_covers_earlier_usage", "rollout_unavailable"],
      },
      cost: { ...price, outputTokens: 10 },
      costObservedAt: earlier,
    },
    { cost },
    { usage: { coverage: "unavailable" } },
    { cost: { ...cost, outputTokens: 10 }, usage: partial },
  );
  check(
    { usage: corrected, cost: price, costObservedAt: after },
    { ...stored, usage: current },
    { usage: { ...old, tokensUpdatedAt: undefined } },
    { usage: { ...old, observedAt: after }, cost },
  );
  check(complete, stored, { usage: current });
  check(
    { ...complete, usage: corrected },
    { ...stored, usage: current },
    { usage: { ...old, observedAt: after } },
  );
  check(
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
    stored,
    {
      usage: {
        ...current,
        coverageScope: ["owner"],
        inputTokens: 8,
        totalTokens: 10,
      },
    },
  );
  check(complete, { ...stored, usage: partial }, { usage: current });
  check(
    { usage: { ...unavailable, byRole: latest.byRole } },
    { usage: { ...partial, coverageScope: null } },
    { usage: current },
  );
  // When the update times tie, a later coverage check must not redate stale tokens.
  check(
    { usage: corrected },
    { usage: current },
    {
      usage: {
        ...old,
        tokensUpdatedAt: current.tokensUpdatedAt,
        observedAt: after,
        tokensObservedAt: before,
      },
    },
  );
  check(
    { usage: latest, cost: price },
    { ...stored, usage: current, costObservedAt: null },
    { usage: { ...old, cacheWriteInputTokensReported: false } },
  );
  check(
    complete,
    { ...stored, usage: current },
    {
      usage: { ...current, warnings: ["cost_estimate_covers_earlier_usage"] },
    },
  );
  check(
    {
      usage: {
        ...latest,
        cacheWriteInputTokens: 0,
        cacheWriteInputTokensReported: false,
        coverageScope,
      },
      cost: price,
    },
    { usage: { coverage: "unavailable" }, cost },
    {
      usage: {
        ...current,
        cacheWriteInputTokens: 0,
        cacheWriteInputTokensReported: false,
      },
    },
  );
});

test("stored costs validate measured roles, coverage and completion", () => {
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
    const lines = records.map((index) => sessions.records[index]);
    assert.deepEqual(await readUsage(lines, options), expected);
  });
}

test("usage counters retain their JSON spelling across Unicode encodings", () => {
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
