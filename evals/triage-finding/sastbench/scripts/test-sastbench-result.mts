#!/usr/bin/env node
import assert from "node:assert/strict";
import test from "node:test";
import { ResultFailureReason } from "promptfoo";
import { parseCaseOutcome } from "./sastbench-result.mts";
import { afterEach } from "../assertions/sastbench-metrics.mts";
import triageIo from "../../assertions/triage-io.mts";
import grade from "../assertions/sastbench-verdict.mts";
import { answer, scannerFinding as finding } from "./sastbench-fixture.mts";

const id = finding.input_id;
const json = answer(finding);
const fenced = "Summary\n\n   ```json\n" + json + "\n   ```";
const verdict = (output: string) => parseCaseOutcome(output, id).verdict;
const truncated =
  '\x60\x60\x60json\n{"schema_version":"triage-finding/v0","findings":[{"evidence":["' +
  '\\"x'.repeat(32_000);

test("the boundary assessment accepts explicit unknowns for unresolved cases", () => {
  const output = answer({
    ...finding,
    verdict: "needs_review",
    boundary_assessment: {
      ...finding.boundary_assessment,
      product_surface: "unknown",
      policy_basis: "unknown",
      boundary_crossed: null,
    },
    exploitability_stack_rank: {
      ...finding.exploitability_stack_rank,
      rank_queue: "needs_review",
    },
    fix_finding_handoff: null,
  });
  assert.equal(verdict(output), "needs_review");
});

test("SastBench accepts plain JSON or complete line-delimited blocks after malformed blocks", () => {
  for (const output of [
    json,
    fenced.replaceAll("\n", "\r\n"),
    fenced + "`",
    fenced.replaceAll("```", "````"),
    JSON.stringify(Array(32_000).fill({})) + "\n" + fenced,
    "Example: " + json + "\n" + fenced,
    fenced + "\n" + json + " (example)",
    "```typescript\n{}\n```\n" + fenced.replace("```json", "```"),
    truncated + "\n```\n" + fenced,
  ])
    assert.equal(verdict(output), "confirmed");
  for (const output of [
    "Summary: " + json,
    fenced.replace("```json", "````json"),
    "```json " + json + "```",
    "```json\ninvalid\n```\n" + json,
    "```json\ntruncated output\n".repeat(16_000),
  ])
    assert.throws(() => verdict(output), /parseable triage-finding/);
});

test("multiple verdict blocks earn no decision, even if identical", () => {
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
    fenced + "\n" + fenced,
    fenced + "\n" + closed,
    closed + "\n" + fenced,
    fenced + "\n" + closed + "`",
    closed + "`\n" + fenced,
    closed + "\n" + fenced + "`",
    fenced + "`\n" + closed,
    ...["The template starts with {.", 'The template starts with ".'].flatMap(
      (prose) => [
        prose + "\n" + dismissal + "\n" + fenced,
        fenced + "\n" + prose + "\n" + dismissal,
      ],
    ),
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
    /findings\/0\/verdict/,
  );
});

test("the assertion and counters require the selected verdict to match the schema", () => {
  for (const output of [
    answer({ ...finding, verdict: undefined }),
    answer({
      ...finding,
      exploitability_stack_rank: {
        ...finding.exploitability_stack_rank,
        rationale: " \t\n",
      },
    }),
    answer({
      ...finding,
      exploitability_stack_rank: {
        ...finding.exploitability_stack_rank,
        drivers: ["Required privileges", " "],
      },
    }),
    answer({ ...finding, evidence: undefined }),
    answer({ ...finding, evidence: [42] }),
    answer({ ...finding, boundary_assessment: {} }),
    answer({
      ...finding,
      boundary_assessment: {
        ...finding.boundary_assessment,
        policy_basis: " ",
      },
    }),
    answer({
      ...finding,
      boundary_assessment: {
        ...finding.boundary_assessment,
        product_surface: "\t\n",
      },
    }),
    answer({ ...finding, proof_gaps: undefined }),
    "```json\n" + answer({ ...finding, evidence: null }) + "\n```\n" + fenced,
  ]) {
    assertInvalid(output, /Invalid triage result/);
  }
});

function assertInvalid(output: string, reason: RegExp) {
  const vars = { case_id: id };
  const test = {
    metadata: { ground_truth: "true_positive", sample_weight: 2.5 },
  };
  assert.match(grade(output, { vars, test }).reason, reason);
  const { namedScores, metadata } = afterEach({
    test,
    result: { vars, response: { output } },
  }).result;
  assert.equal(metadata.sastbench.status, "invalid_output");
  assert.equal(namedScores.strict_fn, 2.5);
  assert.equal(namedScores.decided_cases, 0);
  assert.equal(namedScores.abstention, 0);
  assert.equal(namedScores.invalid_output, 2.5);
  assert.equal(namedScores.confirmed_total, 0);
}

test("a verdict with a conflicting fix handoff gets no decision or abstention credit", () => {
  for (const status of ["not_actionable", "needs_review"]) {
    const output = answer({
      ...finding,
      verdict: status,
      exploitability_stack_rank: {
        ...finding.exploitability_stack_rank,
        rank_queue: status === "needs_review" ? status : null,
        rank: status === "needs_review" ? 1 : null,
        drivers: [],
      },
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
    assertInvalid(output, /fix_finding_handoff/);
  }
});

test("confirmation requires a supported boundary crossing", () => {
  assertInvalid(
    answer({ ...finding, boundary_assessment: undefined }),
    /boundary_assessment/,
  );
  for (const boundary_crossed of [false, null]) {
    const boundary_assessment = {
      ...finding.boundary_assessment,
      boundary_crossed,
    };
    assertInvalid(
      answer({ ...finding, boundary_assessment }),
      /boundary_crossed/,
    );
    const unresolved = {
      ...finding,
      boundary_assessment,
      verdict: "needs_review",
      exploitability_stack_rank: {
        ...finding.exploitability_stack_rank,
        rank_queue: "needs_review",
        rank: 1,
        drivers: [],
      },
      fix_finding_handoff: null,
    };
    assert.equal(verdict(answer(unresolved)), "needs_review");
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
    const general = triageIo(output, {
      vars: {
        expected_ids: id,
        expected_source_types: finding.source_type,
        expected_verdicts: verdict,
      },
    });
    assert.equal(general.pass, false);
    assert.match(general.reason, /rank/);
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

test("provider errors take precedence over complete or truncated output", () => {
  for (const output of [json, truncated]) {
    const result = {
      vars: { case_id: id },
      response: { output, error: "Provider timed out" },
      cost: 0.25,
    };
    const metadata = { ground_truth: "true_positive", sample_weight: 2.5 };
    const row = afterEach({ test: { metadata }, result }).result;
    assert.partialDeepStrictEqual(row, result);
    assert.deepEqual(row.metadata.sastbench, {
      status: "model_error",
      verdict: null,
      error: "Provider timed out",
      sampleWeight: 2.5,
    });
    assert.partialDeepStrictEqual(row.namedScores, {
      model_error: 2.5,
      invalid_output: 0,
      execution_or_parse_error: 2.5,
      strict_fn: 2.5,
      decided_cases: 0,
      confirmed_total: 0,
    });
  }
});

test("evaluation errors exclude a decision but incorrect verdicts still count", () => {
  const score = (failureReason: ResultFailureReason, error: string) =>
    afterEach({
      test: { metadata: { ground_truth: "false_positive" } },
      result: {
        vars: { case_id: id },
        response: { output: json },
        failureReason,
        error,
      },
    }).result;
  const failed = score(ResultFailureReason.ERROR, "Grading aborted");
  assert.equal(failed.metadata.sastbench.status, "evaluation_error");
  assert.equal(failed.metadata.sastbench.error, "Grading aborted");
  assert.partialDeepStrictEqual(failed.namedScores, {
    evaluation_error: 1,
    execution_or_parse_error: 1,
    model_error: 0,
    decided_cases: 0,
    strict_fp: 1,
  });
  const wrong = score(ResultFailureReason.ASSERT, "Wrong verdict");
  assert.equal(wrong.metadata.sastbench.status, "ok");
  assert.partialDeepStrictEqual(wrong.namedScores, {
    execution_or_parse_error: 0,
    decided_cases: 1,
    decided_fp: 1,
  });
});
