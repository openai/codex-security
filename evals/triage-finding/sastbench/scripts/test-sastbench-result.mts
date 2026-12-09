#!/usr/bin/env node
import assert from "node:assert/strict";
import test from "node:test";
import { parseCaseOutcome } from "./sastbench-result.mts";
import { afterEach } from "../assertions/sastbench-metrics.mts";
import grade from "../assertions/sastbench-verdict.mts";
import { answer, scannerFinding as finding } from "./sastbench-fixture.mts";

const id = finding.input_id;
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

test("the assertion and counters require the selected verdict to match the schema", () => {
  const vars = { case_id: id };
  const test = {
    metadata: { ground_truth: "true_positive", sample_weight: 2.5 },
  };
  for (const output of [
    answer({ ...finding, evidence: undefined }),
    answer({ ...finding, evidence: [42] }),
    answer({ ...finding, boundary_assessment: {} }),
    answer({ ...finding, proof_gaps: undefined }),
    "```json\n" + answer({ ...finding, evidence: null }) + "\n```\n" + fenced,
  ]) {
    assert.match(grade(output, { vars, test }).reason, /Invalid triage result/);
    const { namedScores, metadata } = afterEach({
      test,
      result: { vars, response: { output } },
    }).result;
    assert.equal(metadata.sastbench.status, "invalid_output");
    assert.equal(namedScores.invalid_output, 2.5);
    assert.equal(namedScores.strict_fn, 2.5);
    assert.equal(namedScores.decided_cases, 0);
    assert.equal(namedScores.confirmed_total, 0);
  }
});

test("a verdict with a conflicting fix handoff gets no decision or abstention credit", () => {
  const vars = { case_id: id };
  const test = {
    metadata: { ground_truth: "true_positive", sample_weight: 2.5 },
  };
  for (const [verdict, fix_finding_handoff] of [
    ["confirmed", null],
    ["confirmed", "  "],
    ["not_actionable", "Fix the example"],
    ["needs_review", "Fix the example"],
  ]) {
    const output = answer({ ...finding, verdict, fix_finding_handoff });
    assert.match(grade(output, { vars, test }).reason, /fix_finding_handoff/);
    const { namedScores, metadata } = afterEach({
      test,
      result: { vars, response: { output } },
    }).result;
    assert.equal(metadata.sastbench.status, "invalid_output");
    assert.equal(namedScores.strict_fn, 2.5);
    assert.equal(namedScores.decided_cases, 0);
    assert.equal(namedScores.abstention, 0);
  }
});

test("a conflicting review queue earns no decision or abstention credit", () => {
  const vars = { case_id: id };
  for (const [verdict, rank_queue, rank, drivers] of [
    ["confirmed", null, null, []],
    ["confirmed", "confirmed", 2, []],
    ["needs_review", "confirmed", 1, []],
    ["not_actionable", "needs_review", 1, []],
    ["not_actionable", null, null, ["priority"]],
  ] as const) {
    const output = answer({
      ...finding,
      verdict,
      fix_finding_handoff:
        verdict === "confirmed" ? finding.fix_finding_handoff : null,
      exploitability_stack_rank: {
        ...finding.exploitability_stack_rank,
        rank_queue,
        rank,
        drivers,
      },
    });
    const test = {
      metadata: {
        ground_truth:
          verdict === "confirmed" ? "true_positive" : "false_positive",
        sample_weight: 2.5,
      },
    };
    assert.match(grade(output, { vars, test }).reason, /rank/);
    const { namedScores } = afterEach({
      test,
      result: { vars, response: { output } },
    }).result;
    assert.equal(namedScores.invalid_output, 2.5);
    assert.equal(namedScores.decided_cases, 0);
    assert.equal(namedScores.abstention, 0);
  }
});

test("confirmed requires a supported security boundary crossing", () => {
  const vars = { case_id: id };
  const test = {
    metadata: { ground_truth: "true_positive", sample_weight: 2.5 },
  };
  for (const boundary_crossed of [false, null]) {
    const boundary_assessment = {
      ...finding.boundary_assessment,
      boundary_crossed,
    };
    const output = answer({ ...finding, boundary_assessment });
    assert.match(grade(output, { vars, test }).reason, /boundary_crossed/);
    const { namedScores } = afterEach({
      test,
      result: { vars, response: { output } },
    }).result;
    assert.equal(namedScores.invalid_output, 2.5);
    assert.equal(namedScores.strict_fn, 2.5);
    assert.equal(namedScores.confirmed_total, 0);
    assert.equal(namedScores.decided_cases, 0);

    const unresolved = {
      ...finding,
      boundary_assessment,
      verdict: "needs_review",
      fix_finding_handoff: null,
      exploitability_stack_rank: {
        ...finding.exploitability_stack_rank,
        rank_queue: "needs_review",
      },
    };
    assert.equal(verdict(answer(unresolved)), "needs_review");
  }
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
