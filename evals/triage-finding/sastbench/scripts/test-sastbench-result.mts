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
    /findings\/0\/verdict/,
  );
});

test("the assertion and counters require the selected verdict to match the schema", () => {
  const vars = { case_id: id };
  const test = {
    metadata: { ground_truth: "true_positive", sample_weight: 2.5 },
  };
  for (const output of [
    answer({ ...finding, verdict: undefined }),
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
  for (const status of ["not_actionable", "needs_review"]) {
    const output = answer({
      ...finding,
      verdict: status,
      fix_finding_handoff: null,
    });
    assert.equal(verdict(output), status);
  }
  for (const [verdict, fix_finding_handoff] of [
    ["confirmed", null],
    ["confirmed", undefined],
    ["needs_review", undefined],
    ["not_actionable", undefined],
    ["confirmed", "  "],
    ["not_actionable", ""],
    ["not_actionable", "  "],
    ["needs_review", ""],
    ["needs_review", "  "],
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

test("blank text in a required field or a supplied list item earns no credit", () => {
  const result = JSON.parse(json);
  const item = result.findings[0];
  item.affected_locations.push({ ...item.affected_locations[0] });
  const groups = [
    [result.repository, ["path"]],
    [
      item,
      [
        "triage_item_id",
        "input_id",
        "title",
        "recommended_next_step",
        "evidence",
        "counterevidence",
        "proof_gaps",
        "reachable_path",
      ],
    ],
    [
      item.normalized_input,
      [
        "vulnerable_component",
        "claimed_source",
        "claimed_sink",
        "claimed_control",
        "affected_version_or_path",
        "impact",
        "preconditions",
        "references",
      ],
    ],
    [item.affected_locations[1], ["label", "path", "lines", "detail"]],
  ] as const;
  const test = {
    metadata: { ground_truth: "true_positive", sample_weight: 2.5 },
  };
  for (const [target, fields] of groups) {
    for (const field of fields) {
      const original = target[field];
      for (const blank of ["", " \t\n", "\u00a0"]) {
        target[field] = Array.isArray(original) ? ["Example", blank] : blank;
        const output = JSON.stringify(result);
        const vars = { case_id: item.input_id };
        assert.match(
          grade(output, { vars, test }).reason,
          /Invalid triage result/,
          field,
        );
        const { namedScores } = afterEach({
          test,
          result: { vars, response: { output } },
        }).result;
        assert.partialDeepStrictEqual(
          namedScores,
          {
            invalid_output: 2.5,
            strict_fn: 2.5,
            decided_cases: 0,
            confirmed_total: 0,
          },
          field,
        );
      }
      target[field] = original;
    }
  }
  item.normalized_input.claimed_source = "unknown";
  item.affected_locations = [];
  item.evidence = [];
  assert.equal(verdict(JSON.stringify(result)), "confirmed");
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
