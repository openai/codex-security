import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileHash, sha } from "./inputs.mts";
import suite from "./suite.json" with { type: "json" };

test("extra matched trials require only their own pair members", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pqc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  function command(...args: string[]) {
    return JSON.parse(
      execFileSync(process.execPath, ["--experimental-strip-types", "comparison.mts", ...args], {
        cwd: import.meta.dirname,
        encoding: "utf8",
      }),
    );
  }
  const { fixture_manifest_sha256 } = command("verify");
  const decision_rule_sha256 = fileHash(join(import.meta.dirname, "decision-rule.json"));
  const runs = suite.cases.flatMap((row) =>
    ["model-baseline", "model-skill"].flatMap((arm) =>
      ["0", "1", "2"].map((trial_id) => ({
        case_id: row.id,
        arm,
        trial_id,
        status: "completed",
        model_id: "synthetic",
        model_id_verified: true,
        host: "test",
        access_treatment: "offline",
        settings: {},
        tools: [],
        independent_execution: true,
        ordinary_tool_policy_sha256: sha("policy"),
        fixture_manifest_sha256,
        decision_rule_sha256,
        prompt_sha256: sha(row.prompt),
        skill_sha256: arm === "model-skill" ? sha("skill") : null,
        duration_seconds: 0,
        reviewer: "test",
        output_sha256: sha("output"),
        adjudication: {
          true_positive_ids: row.positive_ids,
          evidence_refs: ["synthetic"],
          false_positives: [],
          unsupported_claims: [],
          checks: Object.fromEntries(row.checks.map((id) => [id, "passed"])),
          forbidden_claims: Object.fromEntries(row.forbidden_claims.map((id) => [id, "absent"])),
        },
      })),
    ),
  );
  const judgments = join(dir, "judgments.json");
  function addTrial(caseId: string) {
    const initial = runs.filter((r) => r.case_id === caseId && r.trial_id === "0");
    runs.push(...initial.map((r) => ({ ...r, trial_id: "extra" })));
    writeFileSync(judgments, JSON.stringify({ schema_version: 2, runs }));
    return command("decide", "--comparison", "skill-value", "--judgments", judgments);
  }
  assert.equal(addTrial("key-lifecycle").status, "needs-human-review");
  const { paired_results } = command("score", "--judgments", judgments);
  assert(paired_results.every((r: { trial_id: string }) => r.trial_id !== "extra"));
  const {
    id,
    case_ids: [left, right],
  } = suite.paired_cases[0];
  const decision = addTrial(left);
  assert.equal(decision.status, "blocked");
  assert.equal(decision.reasons.length, 1);
  assert(decision.reasons[0].includes(id));
  // Verify decisions on large evidence files without multiplying the number of trials.
  runs[0].adjudication.evidence_refs.push("e".repeat(8_000_000));
  assert.equal(addTrial(right).status, "needs-human-review");
});
