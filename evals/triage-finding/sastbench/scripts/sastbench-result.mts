import { readFileSync } from "node:fs";
import { Ajv } from "ajv";
import {
  extractTriageResult,
  fixHandoffError,
  rankError,
} from "../../assertions/output.mts";

export { extractTriageResult };

const ajv = new Ajv();
const validate = ajv.compile(
  JSON.parse(
    readFileSync(
      new URL("../../schemas/triage-result-v0.schema.json", import.meta.url),
      "utf8",
    ),
  ),
);

const VALID_VERDICTS = new Set(["confirmed", "not_actionable", "needs_review"]);

export function parseCaseOutcome(output: unknown, expectedInputId: string) {
  const result = extractTriageResult(output);
  if (!Array.isArray(result.findings) || result.findings.length !== 1) {
    throw new Error("SastBench triage output must contain exactly one finding");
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
  if (!VALID_VERDICTS.has(finding.verdict)) {
    throw new Error(
      `SastBench output has unsupported verdict: ${finding.verdict}`,
    );
  }
  if (!validate(result)) {
    throw new Error(
      `Invalid triage result: ${ajv.errorsText(validate.errors)}`,
    );
  }
  const error = fixHandoffError(finding) ?? rankError(finding);
  if (error) throw new Error(`Invalid triage result: ${error}`);

  // SastBench grades one finding, so any populated queue starts and ends at 1.
  if (
    finding.verdict !== "not_actionable" &&
    finding.exploitability_stack_rank!.rank !== 1
  ) {
    throw new Error(
      `Invalid triage result: expected rank 1 in the ${finding.verdict} queue`,
    );
  }
  return { verdict: finding.verdict, result };
}
