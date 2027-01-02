import assert from "node:assert/strict";
import { join } from "node:path";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { z } from "../../sdk/typescript/node_modules/zod/index.js";
import { canonical, fileHash, manifest, order, read, sha } from "./inputs.mts";

const path = (name: string) => join(import.meta.dirname, name);
const suite: typeof import("./suite.json") = read(path("suite.json"));
const rule: typeof import("./decision-rule.json") = read(path("decision-rule.json"));
const ruleHash = fileHash(path("decision-rule.json"));
const cases = new Map(suite.cases.map((row) => [row.id, row]));
const arms = suite.arms.map((row) => row.id);
const pairs = suite.paired_cases;
const fixtures = manifest(path("fixtures"));
const fixtureHash = sha(canonical(fixtures));
assert.deepEqual(fixtures, suite.fixture_sha256, "Fixture contents differ from reviewed manifest");
assert.equal(cases.size, suite.cases.length, "Duplicate case");
for (const row of suite.cases)
  for (const key of [...row.checks, ...row.positive_ids])
    assert(Object.hasOwn(suite.rubric_definitions, key), "Eval rubric is incomplete");
const paired = pairs.flatMap((row) => row.case_ids);
assert.equal(new Set(paired).size, paired.length, "Duplicate pair member");
for (const { case_ids, expected_difference } of pairs) {
  const [a, b] = case_ids.map((id) => cases.get(id));
  assert(
    case_ids.length === 2 && a && b && a.prompt === b.prompt && expected_difference,
    "Invalid paired cases",
  );
}
assert(suite.decision_rule === "decision-rule.json" && rule.minimum_independent_trials_per_case >= 2);

const text = z.string().refine((v) => v.trim().length > 0);
const refs = z.array(text).min(1);
const digest = z.string().regex(/^[0-9a-f]{64}$/u);
const claim = z.array(z.strictObject({ claim: text, reason: text, output_location: text }));
const states = ["passed", "failed", "unknown"] as const;
const completed = z.object({
  status: z.literal("completed"),
  model_id: text,
  model_id_verified: z.literal(true),
  host: text,
  access_treatment: text,
  reviewer: text,
  settings: z.custom<object>((o) => o !== null && typeof o === "object" && !Array.isArray(o)),
  tools: z.array(z.string()),
  fixture_manifest_sha256: z.literal(fixtureHash),
  output_sha256: digest,
  prompt_sha256: digest,
  duration_seconds: z.number().nonnegative(),
  skill_sha256: digest.nullish(),
  helper_zip_sha256: digest.nullish(),
  ordinary_tool_policy_sha256: digest.nullish(),
  decision_rule_sha256: digest.nullish(),
  independent_execution: z.boolean().optional(),
  adjudication: z.object({
    true_positive_ids: z.array(text),
    false_positives: claim,
    unsupported_claims: claim,
    checks: z.record(text, z.enum(states)),
    forbidden_claims: z.record(text, z.enum(["absent", "present", "unknown"])).optional(),
    evidence_refs: refs,
  }),
});
const documentSchema = z.strictObject({
  schema_version: z.literal([1, 2]),
  runs: z.array(
    z.looseObject({
      arm: z.enum(arms),
      case_id: z.enum([...cases.keys()]),
      trial_id: text.refine((v) => [...v].length <= 100).optional(),
    }),
  ),
});
type Run = z.infer<typeof documentSchema>["runs"][number];

function grade(raw: Run, repeated: boolean) {
  assert(!repeated || raw.trial_id, "Repeated-run records require trial IDs");
  const { arm, case_id, trial_id = "legacy-single-trial" } = raw;
  const identity = { arm, case_id, trial_id };
  if (raw.status === "blocked" || raw.status === "not-run") {
    assert(!Object.hasOwn(raw, "adjudication"), "Unrun work cannot be scored");
    return {
      ...identity,
      status: raw.status,
      reason: text.parse(raw.reason),
    } as const;
  }
  const { reviewer, model_id_verified, adjudication: a, ...run } = completed.parse(raw);
  const row = cases.get(case_id)!;
  assert.equal(run.prompt_sha256, sha(row.prompt), "The case prompt changed");
  if (arm !== "managed-workflow") {
    assert.equal(!!run.skill_sha256, arm !== "model-baseline", "Unexpected skill identity");
    assert.equal(!!run.helper_zip_sha256, arm === "model-skill-helpers", "Unexpected helper identity");
  }
  if (repeated)
    assert(
      run.independent_execution &&
        run.ordinary_tool_policy_sha256 &&
        run.decision_rule_sha256 === ruleHash &&
        a.forbidden_claims,
      "Incomplete repeated-run evidence",
    );
  const hits = new Set(a.true_positive_ids);
  const tp = hits.size,
    fp = a.false_positives.length;
  assert(
    tp === a.true_positive_ids.length && a.true_positive_ids.every((id) => row.positive_ids.includes(id)),
    "Invalid true positives",
  );
  const forbidden =
    a.forbidden_claims ?? Object.fromEntries(row.forbidden_claims.map((id) => [id, "unknown"]));
  assert.deepEqual(new Set(Object.keys(forbidden)), new Set(row.forbidden_claims));
  assert.deepEqual(new Set(Object.keys(a.checks)), new Set(row.checks));
  const rubric = { passed: 0, failed: 0, unknown: 0 };
  for (const state of Object.values(a.checks)) rubric[state]++;
  return {
    ...identity,
    ...run,
    independent_execution: run.independent_execution === true,
    ordinary_tool_policy_sha256: run.ordinary_tool_policy_sha256 ?? null,
    decision_rule_sha256: run.decision_rule_sha256 ?? null,
    skill_sha256: run.skill_sha256 ?? null,
    helper_zip_sha256: run.helper_zip_sha256 ?? null,
    true_positive_count: tp,
    false_positive_count: fp,
    missed_positive_ids: row.positive_ids.filter((id) => !hits.has(id)),
    precision: tp + fp ? tp / (tp + fp) : null,
    recall: row.positive_ids.length ? tp / row.positive_ids.length : null,
    unsupported_claim_count: a.unsupported_claims.length,
    rubric_checks: a.checks,
    forbidden_claims: forbidden,
    rubric,
  };
}
type Complete = Extract<ReturnType<typeof grade>, { status: "completed" }>;
const missed = (r: Complete) => r.missed_positive_ids.length || r.rubric.failed || r.rubric.unknown;
const unresolved = (r: Complete) => Object.values(r.forbidden_claims).some((v) => v !== "absent");
const signature = (r: Complete) =>
  canonical([r.model_id, r.host, r.access_treatment, r.settings, r.ordinary_tool_policy_sha256]);
const treatment = (r: Complete) => canonical([r.skill_sha256, r.helper_zip_sha256]);
const skill = (r: Complete) => r.skill_sha256;
const same = (rows: Complete[], key: (row: Complete) => unknown) => new Set(rows.map(key)).size === 1;

function compare(document: unknown, comparison_id?: string, assessment?: unknown) {
  const { runs, schema_version } = documentSchema.parse(document);
  const results = runs.map((run) => grade(run, schema_version === 2));
  const key = (arm: string, id: string, trial: string) => JSON.stringify([arm, id, trial]);
  const lookup = new Map(results.map((r) => [key(r.arm, r.case_id, r.trial_id), r]));
  assert.equal(lookup.size, results.length, "Duplicate run");
  const complete = results.filter((r) => r.status === "completed");
  const forArm = (arm: string) => complete.filter((r) => r.arm === arm);
  const paired_results = [];
  for (const arm of [...arms].sort(order)) {
    const trials = new Set(results.filter((r) => r.arm === arm).map((r) => r.trial_id));
    for (const trial_id of [...trials].sort(order))
      for (const { id: pair_id, case_ids } of pairs) {
        const members = case_ids.map((id) => lookup.get(key(arm, id, trial_id)));
        if (members.every((r) => !r)) continue;
        const passed = members.every(
          (r) =>
            r?.status === "completed" &&
            !missed(r) &&
            !unresolved(r) &&
            !r.false_positive_count &&
            !r.unsupported_claim_count,
        );
        paired_results.push({
          arm,
          trial_id,
          pair_id,
          status: passed ? "passed" : "not-established",
        });
      }
  }
  if (comparison_id === undefined) {
    const matched = complete.every((r) =>
      arms.every((a) => lookup.get(key(a, r.case_id, r.trial_id))?.status === "completed"),
    );
    return {
      schema_version: 2,
      suite: suite.id,
      fixture_manifest_sha256: fixtureHash,
      results,
      paired_results,
      all_target_arms_comparable:
        matched &&
        new Set(complete.map((r) => r.case_id)).size === cases.size &&
        same(complete, signature) &&
        arms.every((a) => same(forArm(a), treatment)) &&
        same([...forArm("model-skill"), ...forArm("model-skill-helpers")], skill),
      limit:
        "Metrics summarize explicit human adjudication. Missing executions or differing treatments prevent equivalent comparisons; no winner or model capability is inferred.",
    };
  }
  const choice = rule.comparisons.find((c) => c.id === comparison_id);
  assert(choice, "Unknown decision comparison");
  const selected = [choice.baseline, choice.candidate];
  const relevant = selected.flatMap(forArm);
  const reasons: string[] = [];
  if (results.some((r) => selected.includes(r.arm) && r.status !== "completed"))
    reasons.push("Some selected runs are blocked or unrun");
  if (schema_version !== 2) reasons.push("Independent repeated-run metadata is missing");
  if (!same(relevant, signature))
    reasons.push("Model, host, access, settings, evidence or ordinary-tool policy differs");
  for (const arm of selected)
    if (!same(forArm(arm), treatment))
      reasons.push("The " + arm + " treatment is absent or changed between runs");
  if (comparison_id === "helper-value" && !same(relevant, skill))
    reasons.push("The helper comparison changed the thin skill");
  for (const id of cases.keys()) {
    const [left, right] = selected.map(
      (arm) =>
        new Map(
          forArm(arm)
            .filter((r) => r.case_id === id)
            .map((r) => [r.trial_id, r]),
        ),
    );
    if (
      left.size < rule.minimum_independent_trials_per_case ||
      !isDeepStrictEqual(new Set(left.keys()), new Set(right.keys()))
    ) {
      reasons.push("Incomplete matched repeated trials for " + id);
      continue;
    }
    for (const trial of [...left.keys()].sort(order)) {
      const a = left.get(trial)!,
        b = right.get(trial)!;
      const where = id + "/" + trial;
      if (missed(b)) reasons.push("Candidate missed a positive or rubric check: " + where);
      if (unresolved(b)) reasons.push("Candidate has an unresolved forbidden claim: " + where);
      if (
        b.false_positive_count > a.false_positive_count ||
        b.unsupported_claim_count > a.unsupported_claim_count
      )
        reasons.push("Candidate added incorrect or unsupported claims: " + where);
    }
  }
  for (const pair of paired_results)
    if (pair.arm === choice.candidate && pair.status !== "passed")
      reasons.push("Candidate did not establish both sides of pair: " + pair.pair_id + "/" + pair.trial_id);
  const judgments_sha256 = sha(canonical(document));
  const result = {
    schema_version: 1,
    comparison_id,
    suite: suite.id,
    decision_rule_sha256: ruleHash,
    judgments_sha256,
    status: reasons.length ? "blocked" : "needs-human-review",
    reasons,
    automatic_approval: false,
    limit:
      "This is a controlled-suite decision aid, not product approval, certification or a population error-rate estimate.",
  };
  if (reasons.length || assessment === undefined) return result;
  z.strictObject({
    comparison_id: z.literal(comparison_id),
    judgments_sha256: z.literal(judgments_sha256),
    reviewer: text,
    independent_adjudication: z.literal(true),
    reviewed_at: z.iso.datetime({ offset: true }),
    material_benefit: z.strictObject({
      category: z.enum(rule.benefit_categories),
      measurement: text,
      conclusion: text,
    }),
    limitations: text,
    maintenance_cost: text,
    evidence_refs: refs,
  }).parse(assessment);
  return { ...result, status: "candidate-for-owner-review", assessment };
}

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    judgments: { type: "string" },
    comparison: { type: "string" },
    assessment: { type: "string" },
  },
});
const [mode] = positionals;
assert(
  positionals.length === 1 &&
    ["verify", "score", "decide"].includes(mode) &&
    (mode === "verify") === (values.judgments === undefined) &&
    (mode === "decide") === (values.comparison !== undefined) &&
    (mode === "decide" || values.assessment === undefined),
  "Expected verify, score --judgments FILE, or decide --judgments FILE --comparison ID [--assessment FILE]",
);
const result =
  mode === "verify"
    ? {
        status: "verified",
        fixture_manifest_sha256: fixtureHash,
        cases: cases.size,
        pairs: pairs.length,
      }
    : compare(
        read(values.judgments!),
        values.comparison,
        values.assessment === undefined ? undefined : read(values.assessment),
      );
console.log(JSON.stringify(result, null, 2));
