#!/usr/bin/env node
import assert from "node:assert/strict";
import test from "node:test";
import { parseCaseOutcome } from "./sastbench-result.mts";
import { afterEach } from "../assertions/sastbench-metrics.mts";

const id = "sastbench-000001";
const finding = {
  input_id: id,
  source_type: "scanner_ticket",
  verdict: "confirmed",
  evidence: ['Inline ```code``` with "quotes" and \\ escapes'],
};
const answer = (...findings: unknown[]) =>
  JSON.stringify({ schema_version: "triage-finding/v0", findings });
const json = answer(finding);
const fenced = "Summary\n\n   ```json\n" + json + "\n   ```";
const verdict = (output: string) => parseCaseOutcome(output, id).verdict;
const truncated =
  '\x60\x60\x60json\n{"schema_version":"triage-finding/v0","findings":[{"evidence":["' +
  '\\"x'.repeat(32_000);

test("SastBench accepts plain JSON or complete line-delimited blocks after malformed blocks", () => {
  for (const output of [
    json,
    fenced.replaceAll("\n", "\r\n"),
    "Example: " + json + "\n" + fenced,
    fenced + "\n" + json + " (example)",
    "```typescript\n{}\n```\n" + fenced.replace("```json", "```"),
    truncated + "\n```\n" + fenced,
  ])
    assert.equal(verdict(output), "confirmed");
  for (const output of [
    "Summary: " + json,
    "```json " + json + "```",
    "```json\ninvalid\n```\n" + json,
    "```json\ntruncated output\n".repeat(16_000),
  ])
    assert.throws(() => verdict(output), /parseable triage-finding/);
});

test("opposite verdict blocks earn no decision in either order", () => {
  const dismissal = answer({
    ...finding,
    verdict: "not_actionable",
    fix_finding_handoff: null,
    exploitability_stack_rank: {
      rank_queue: null,
      rank: null,
      drivers: [],
      rationale: "Dismissed findings have no priority.",
    },
  });
  const closed = fenced.replace(json, dismissal);
  const multiline = JSON.stringify(JSON.parse(dismissal), null, 2);
  assert.equal(verdict(closed), "not_actionable");
  for (const output of [
    fenced + "\n" + closed,
    closed + "\n" + fenced,
    dismissal + "\n" + fenced,
    fenced + "\n" + dismissal,
    json + "\n" + closed,
    closed + "\n" + json,
    fenced + "\n" + multiline,
    multiline + "\n" + fenced,
    fenced + "\nSummary\n" + multiline,
  ]) {
    assert.throws(() => verdict(output), /multiple result blocks/);
    const row = afterEach({
      result: { vars: { case_id: id }, response: { output } },
      test: { metadata: { ground_truth: "true_positive", sample_weight: 2.5 } },
    }).result;
    assert.equal(row.namedScores.invalid_output, 2.5);
    assert.equal(row.namedScores.decided_cases, 0);
    assert.equal(row.namedScores.strict_tp, 0);
  }
});

test("a benchmark row requires exactly one matching scanner finding and a supported verdict", () => {
  assert.throws(() => verdict(answer()), /exactly one finding/);
  assert.throws(() => verdict(answer(finding, finding)), /exactly one finding/);
  assert.throws(
    () => verdict(answer({ ...finding, input_id: "other" })),
    /input_id mismatch/,
  );
  assert.throws(
    () => verdict(answer({ ...finding, source_type: "cve" })),
    /source_type mismatch/,
  );
  assert.throws(
    () => verdict(answer({ ...finding, verdict: "unexpected" })),
    /unsupported verdict/,
  );
});

test("a truncated answer records a weighted parse error and preserves the original result", () => {
  const result = {
    vars: { case_id: id },
    response: { output: truncated, sessionId: "session" },
    latencyMs: 1234,
    cost: 0.25,
    namedScores: { existing_metric: 1 },
  };
  const metadata = { ground_truth: "true_positive", sample_weight: 2.5 };
  const row = afterEach({ test: { metadata }, result }).result;
  assert.partialDeepStrictEqual(row, result);
  assert.equal(row.metadata.sastbench.status, "invalid_output");
  assert.match(row.metadata.sastbench.error!, /parseable triage-finding/);
  assert.equal(row.namedScores.invalid_output, 2.5);
  assert.equal(row.namedScores.strict_fn, 2.5);
});
