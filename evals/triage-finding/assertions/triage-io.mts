import { isRecord } from "../../../sdk/typescript/src/record.ts";
import type { AssertionContext } from "../types.ts";
import {
  fixHandoffError,
  gradeFailures,
  extractTriageResult,
  parseExpected,
  readRank,
} from "./output.mts";

export function binaryVerdict(label: unknown) {
  if (label === "positive") return "confirmed";
  if (label === "negative") return "not_actionable";
}

export default (output: unknown, context: AssertionContext) => {
  const result = extractTriageResult(
    output,
    "Could not find a parseable triage-finding/v0 JSON block.",
  );
  const expectedIds = parseExpected(context.vars.expected_ids);
  const expectedSourceTypes = parseExpected(context.vars.expected_source_types);
  const expectedVerdicts = parseExpected(context.vars.expected_verdicts);
  const failures = [];

  const label = context.vars.expected_binary_label;
  if (label != null && label !== "") {
    const verdict = binaryVerdict(label);
    if (!verdict)
      failures.push("expected_binary_label must be positive or negative");
    else if (expectedVerdicts.length !== 1 || expectedVerdicts[0] !== verdict)
      failures.push(
        `${label} scanbench label: expected_verdicts must be ${verdict}, got ${expectedVerdicts.join(", ")}`,
      );
  }

  if (!Array.isArray(result.findings)) {
    failures.push("findings is not an array");
  } else if (result.findings.length !== expectedIds.length) {
    failures.push(
      `expected ${expectedIds.length} findings, got ${result.findings.length}`,
    );
  }

  const findings: unknown[] = Array.isArray(result.findings)
    ? result.findings
    : [];
  const ranksByQueue = new Map<string, { label: string; rank: number }[]>();
  const itemIds = new Set<string>();
  findings.forEach((finding, index) => {
    const label = expectedIds[index] || `index ${index}`;

    if (!isRecord(finding)) {
      failures.push(`${label}: finding must be an object`);
      return;
    }

    const id = finding.triage_item_id;
    if (typeof id !== "string" || !id.trim() || itemIds.has(id))
      failures.push(`${label}: expected a distinct triage_item_id`);
    else itemIds.add(id);

    for (const [field, expected] of [
      ["input_id", expectedIds[index]],
      ["source_type", expectedSourceTypes[index]],
      ["verdict", expectedVerdicts[index]],
    ] as const) {
      if (finding[field] !== expected) {
        failures.push(
          `${label}: expected ${field} ${expected}, got ${finding[field]}`,
        );
      }
    }

    const rank = readRank(finding);
    if (typeof rank === "string") {
      failures.push(`${label}: ${rank}`);
    } else if (rank !== null && typeof finding.verdict === "string") {
      const ranks = ranksByQueue.get(finding.verdict) || [];
      ranks.push({ label, rank });
      ranksByQueue.set(finding.verdict, ranks);
    }

    for (const field of [
      "affected_locations",
      "reachable_path",
      "evidence",
      "counterevidence",
      "proof_gaps",
    ]) {
      if (!Array.isArray(finding[field])) {
        failures.push(`${label}: ${field} is not an array`);
      }
    }

    const handoff = fixHandoffError(finding);
    if (handoff) failures.push(`${label}: ${handoff}`);
  });

  for (const [rankQueue, ranks] of ranksByQueue) {
    ranks.sort((left, right) => left.rank - right.rank);
    ranks.forEach(({ label, rank }, index) => {
      const expectedRank = index + 1;
      if (rank !== expectedRank) {
        failures.push(
          `${label}: ${rankQueue} ranks must be contiguous from 1; expected ${expectedRank}, got ${rank}`,
        );
      }
    });
  }

  return gradeFailures(
    failures,
    "Triage I/O matched expected source types, order, and verdicts.",
  );
};
