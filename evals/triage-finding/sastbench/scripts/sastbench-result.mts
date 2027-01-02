import { readFileSync } from "node:fs";
import type { TriageResult } from "../../types.ts";
import { Ajv } from "ajv";
import {
  extractTriageResult,
  fixHandoffError,
  readRank,
} from "../../assertions/output.mts";

export { extractTriageResult };

const ajv = new Ajv();
const validate = ajv.compile<TriageResult>(
  JSON.parse(
    readFileSync(
      new URL("../../schemas/triage-result-v0.schema.json", import.meta.url),
      "utf8",
    ),
  ),
);

export function parseCaseOutcome(output: unknown, expectedInputId: string) {
  const result = extractTriageResult(output, undefined, {
    requireSingle: true,
  });
  if (!Array.isArray(result.findings) || result.findings.length !== 1) {
    throw new Error("SastBench triage output must contain exactly one finding");
  }
  if (!validate(result)) {
    throw new Error(
      `Invalid triage result: ${ajv.errorsText(validate.errors)}`,
    );
  }
  const finding = result.findings[0];
  if (finding.input_id !== expectedInputId) {
    throw new Error(
      `SastBench input_id mismatch: expected ${expectedInputId}, got ${finding.input_id}`,
    );
  }
  if (finding.source_type !== "scanner_ticket") {
    throw new Error(
      `SastBench source_type mismatch: expected scanner_ticket, got ${finding.source_type}`,
    );
  }
  const rank = fixHandoffError(finding) ?? readRank(finding);
  if (typeof rank === "string")
    throw new Error(`Invalid triage result: ${rank}`);
  if (
    finding.verdict === "confirmed" &&
    finding.boundary_assessment.boundary_crossed !== true
  ) {
    throw new Error(
      "Invalid triage result: confirmed requires boundary_crossed to be true",
    );
  }

  // SastBench grades one finding, so any populated queue starts and ends at 1.
  if (rank !== null && rank !== 1) {
    throw new Error(
      `Invalid triage result: expected rank 1 in the ${finding.verdict} queue`,
    );
  }
  return { verdict: finding.verdict, result };
}
