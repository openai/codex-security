#!/usr/bin/env node
import { isMain } from "../../../sdk/typescript/scripts/is-main.mjs";
import type { CalibrationCase, CalibrationVariant } from "../types.ts";

import fs from "node:fs";
import { hash } from "node:crypto";
import path from "node:path";
import { parseArgs } from "node:util";
import { stringify } from "yaml";

const DEFAULT_DATASET = path.join(
  import.meta.dirname,
  "..",
  "datasets",
  "triage-calibration-seed.json",
);
const DEFAULT_OUTPUT = path.join(
  import.meta.dirname,
  "..",
  "tests",
  "calibration-oss.yaml",
);
const DEFAULT_REPO_ROOT = "evals/triage-finding/artifacts/calibration-repos";

interface CalibrationOptions {
  datasetPath?: string;
  repoRoot?: string;
  caseId?: string | null;
  variantId?: string | null;
}

export function calibrationArgs(
  command: "generate" | "hydrate",
  args = process.argv.slice(2),
) {
  const hydrate = command === "hydrate";
  const { values } = parseArgs({
    args,
    options: {
      dataset: { type: "string", default: DEFAULT_DATASET },
      "repo-root": { type: "string" },
      case: { type: "string" },
      variant: { type: "string" },
      "dry-run": { type: "boolean" },
      output: { type: "string" },
    },
  });
  if (hydrate && values.output !== undefined)
    throw new Error("--output is only available when generating tests");
  if (!hydrate && values["dry-run"] !== undefined)
    throw new Error("--dry-run is only available when hydrating repositories");
  const root =
    values["repo-root"] ??
    (hydrate
      ? path.join(import.meta.dirname, "..", "artifacts", "calibration-repos")
      : DEFAULT_REPO_ROOT);
  return {
    datasetPath: hydrate ? path.resolve(values.dataset) : values.dataset,
    output: values.output ?? DEFAULT_OUTPUT,
    dryRun: values["dry-run"] ?? false,
    repoRoot: hydrate ? path.resolve(root) : root,
    caseId: values.case ?? null,
    variantId: values.variant ?? null,
  };
}

export function variantCaseId(
  testCase: Pick<CalibrationCase, "case_id">,
  variant: CalibrationVariant,
) {
  return `calibration-${hash("sha256", `${testCase.case_id}\0${variant.checkout_ref}`).slice(0, 16)}`;
}

function evidenceTerms(testCase: CalibrationCase) {
  const terms = (testCase.finding.anchor_locations || []).map(
    (location) => location.path,
  );
  return [...new Set(terms)];
}

function findingInput(testCase: CalibrationCase, id: string) {
  const finding = testCase.finding;
  const lines = [
    `Source type: ${testCase.source_type}`,
    `1. input_id: ${id}`,
    `   title: ${finding.title}`,
  ];

  if (finding.advisory_ids?.length) {
    lines.push(`   advisory ids: ${finding.advisory_ids.join(", ")}`);
  }
  if (finding.weakness) {
    lines.push(`   weakness: ${finding.weakness}`);
  }
  if (finding.severity) {
    lines.push(`   severity: ${finding.severity}`);
  }
  if (finding.language) {
    lines.push(`   affected language: ${finding.language}`);
  }
  if (finding.anchor_locations?.length) {
    const anchors = finding.anchor_locations
      .map((location) => `${location.path}:${location.line}`)
      .join(", ");
    lines.push(`   anchor locations: ${anchors}`);
  }

  return lines.join("\n");
}

function buildPromptfooTest(
  { testCase, variant, id }: ReturnType<typeof selectedVariants>[number],
  repoRoot: string,
) {
  const terms = evidenceTerms(testCase);
  return {
    description: `calibration ${variant.variant_id}: ${testCase.case_id}`,
    metadata: {
      case_id: id,
      suite: "calibration-oss",
      calibration_case_id: testCase.case_id,
      calibration_variant: variant.variant_id,
      repo: testCase.repo.name,
      expected_binary_label: variant.expected_binary_label,
    },
    vars: {
      case_id: id,
      calibration_repo: id,
      calibration_repo_root:
        repoRoot === DEFAULT_REPO_ROOT ? "" : path.resolve(repoRoot),
      source_type_under_test: testCase.source_type,
      expected_ids: id,
      expected_source_types: testCase.source_type,
      expected_verdicts: variant.expected_verdict,
      expected_binary_label: variant.expected_binary_label,
      expected_evidence_terms: terms.join(", "),
      finding_input: findingInput(testCase, id),
      eval_instructions: `This is an automated OSS calibration eval. Do not ask follow-up questions.
Inspect only the supplied repository checkout, the named anchor locations and the smallest related static evidence needed for the verdict.
Do not spawn subagents, run tests, run builds, start applications, run exploit PoCs, modify files, or search for unrelated vulnerabilities.
Return the normal triage-finding result: concise Markdown plus exactly one fenced JSON block.
The JSON block must conform to schema_version "triage-finding/v0" and include source_type, verdict, evidence, counterevidence, proof_gaps, boundary_assessment, and exploitability_stack_rank.`,
    },
  };
}

export function selectedVariants(args: CalibrationOptions) {
  const dataset: { cases: CalibrationCase[] } = JSON.parse(
    fs
      .readFileSync(args.datasetPath ?? DEFAULT_DATASET, "utf8")
      .replace(/^\uFEFF/u, ""),
  );
  const variants = [];
  for (const testCase of dataset.cases) {
    if (args.caseId != null && testCase.case_id !== args.caseId) {
      continue;
    }

    for (const variant of testCase.variants) {
      if (args.variantId != null && variant.variant_id !== args.variantId) {
        continue;
      }

      variants.push({
        testCase,
        variant,
        id: variantCaseId(testCase, variant),
      });
    }
  }
  if (variants.length === 0) {
    throw new Error("No calibration variants matched the requested filters.");
  }
  return variants;
}

export function generateTests(options: CalibrationOptions = {}) {
  return selectedVariants(options).map((row) =>
    buildPromptfooTest(row, options.repoRoot ?? DEFAULT_REPO_ROOT),
  );
}

if (isMain(import.meta.url)) {
  const args = calibrationArgs("generate");
  const tests = generateTests(args);
  fs.mkdirSync(path.dirname(args.output), { recursive: true });
  fs.writeFileSync(args.output, stringify(tests));
  console.log(`wrote ${tests.length} calibration tests to ${args.output}`);
}
