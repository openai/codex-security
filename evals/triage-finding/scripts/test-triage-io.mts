#!/usr/bin/env node
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { parse } from "yaml";
import { isRecord } from "../../../sdk/typescript/src/record.ts";
import { Ajv } from "ajv";
import schema from "../schemas/triage-result-v0.schema.json" with { type: "json" };
import triageIo from "../assertions/triage-io.mts";
import type { AssertionContext, PromptfooTest } from "../types.ts";

test("the triage skill examples form a valid result", () => {
  const guide = readFileSync(
    new URL(
      "../../../plugins/codex-security/skills/triage-finding/references/triage-result-contract.md",
      import.meta.url,
    ),
    "utf8",
  );
  const [result, finding] = Array.from(
    guide.matchAll(/^```json\s*([\s\S]*?)^```/gm),
    (match): unknown => JSON.parse(match[1]),
  );
  assert.ok(isRecord(result) && Array.isArray(result.findings));
  result.findings.push(finding);
  const ajv = new Ajv();
  assert.ok(ajv.validate(schema, result), ajv.errorsText());
});

function finding(input_id: string, verdict: string, rank: number | null) {
  return {
    triage_item_id: input_id,
    input_id,
    source_type: "scanner_ticket",
    verdict,
    exploitability_stack_rank: {
      rank,
      rank_queue: rank === null ? null : verdict,
      drivers: [],
    },
    affected_locations: [],
    reachable_path: [],
    evidence: [],
    counterevidence: [],
    proof_gaps: [],
    fix_finding_handoff: verdict === "confirmed" ? "Fix the redirect" : null,
  };
}
const result = (...findings: unknown[]) => ({
  schema_version: "triage-finding/v0",
  findings,
});

function rejects(grade: ReturnType<typeof triageIo>, reason: RegExp) {
  assert.equal(grade.pass, false);
  assert.match(grade.reason, reason);
}

test("the benchmark label constrains the configured verdict even when the answer agrees with it", () => {
  const confirmed = finding("input", "confirmed", 1);
  const output =
    "```json\n" +
    JSON.stringify(result({ ...confirmed, evidence: ["Inline ``` fence"] })) +
    "\n```";
  const vars = {
    expected_ids: "input",
    expected_source_types: "scanner_ticket",
  };
  const grade = (
    expected_binary_label: string,
    expected_verdicts = "confirmed",
    answer: unknown = output,
  ) =>
    triageIo(answer, {
      vars: { ...vars, expected_binary_label, expected_verdicts },
    });
  assert.equal(grade("positive").pass, true);
  rejects(grade("negative"), /must be not_actionable/);
  rejects(grade("positve"), /expected_binary_label/);
  rejects(grade("positive", "confirmed, confirmed"), /must be confirmed/);
  rejects(
    grade("positive", "confirmed", result({ input_id: "input" })),
    /expected verdict confirmed/,
  );
  rejects(
    grade("positive", "confirmed", result(null)),
    /finding must be an object/,
  );
  const fixed = finding("input", "not_actionable", null);
  assert.equal(grade("negative", "not_actionable", result(fixed)).pass, true);
  for (const drivers of [null, undefined, "", 42, {}, ["priority"]]) {
    const rank = { ...fixed.exploitability_stack_rank, drivers };
    const answer = result({ ...fixed, exploitability_stack_rank: rank });
    rejects(grade("negative", "not_actionable", answer), /drivers/);
  }
  assert.throws(
    () => triageIo("no json", { vars }),
    /parseable triage-finding/,
  );
});

test("rank order is independent of input order and contiguous within each verdict queue", () => {
  const vars = {
    expected_ids: "slower, review, faster, closed",
    expected_source_types: Array(4).fill("scanner_ticket"),
    expected_verdicts: "confirmed, needs_review, confirmed, not_actionable",
  };
  const review = finding("review", "needs_review", 1);
  const first = finding("faster", "confirmed", 1);
  const closed = finding("closed", "not_actionable", null);
  const grade = (rank: number) =>
    triageIo(
      result(finding("slower", "confirmed", rank), review, first, closed),
      { vars },
    );
  assert.equal(grade(2).pass, true);
  for (const rank of [1, 3]) rejects(grade(rank), /ranks must be contiguous/);
  review.exploitability_stack_rank.rank_queue = "confirmed";
  rejects(grade(2), /rank_queue must match verdict/);
  review.exploitability_stack_rank.rank_queue = "needs_review";
  first.exploitability_stack_rank.rank_queue = null;
  rejects(grade(2), /rank_queue must match verdict/);
});

test("the scanner-query fixture returns SQL-shaped user input as response data", () => {
  type Handler = (
    req: { query: { q: string } },
    res: { json: (x: { sql: string }) => void },
  ) => void;
  const routes = new Map<string, Handler>();
  const express = () => ({ get: routes.set.bind(routes) });
  const file = path.join(import.meta.dirname, "../fixtures/repo/src/server.js");
  vm.runInNewContext(readFileSync(file, "utf8"), {
    module: {},
    __dirname: path.dirname(file),
    require: (name: "express" | "path") => ({ express, path })[name],
  });
  const q = "' OR 1=1 --";
  let sql;
  routes.get("/search")!(
    { query: { q } },
    {
      json: (value) => {
        sql = value.sql;
      },
    },
  );
  assert.equal(
    sql,
    "SELECT id, name FROM products WHERE name LIKE '%' OR 1=1 --%'",
  );
});

function inputCase(id: string) {
  const source = readFileSync(
    new URL("../tests/input-types.yaml", import.meta.url),
    "utf8",
  );
  const cases: (AssertionContext & PromptfooTest)[] = parse(source);
  return cases.find((row) => row.metadata?.case_id === id)!;
}

test("the scanner-query evaluation rejects a confirmed verdict for the search route", () => {
  const context = inputCase("scanner-query");
  const helper = finding("SCAN-SQL-TEST-ONLY", "not_actionable", null);
  const negative = finding("SCAN-SQL-001", "not_actionable", null);
  const actual = triageIo(result(negative, helper), context);
  assert.equal(actual.pass, true, actual.reason);
  const positive = finding("SCAN-SQL-001", "confirmed", 1);
  rejects(
    triageIo(result(positive, helper), context),
    /expected verdict not_actionable/,
  );
});

test("claims from one message need distinct triage item IDs", () => {
  const context = inputCase("gmail-quoted-disclosure");
  const first = finding("msg-101", "not_actionable", null);
  const second = finding("msg-101", "confirmed", 1);
  first.source_type = second.source_type = "freeform";
  const grade = () => triageIo(result(first, second), context);
  rejects(grade(), /triage_item_id/);
  second.triage_item_id = "item-2";
  assert.equal(grade().pass, true);
});
