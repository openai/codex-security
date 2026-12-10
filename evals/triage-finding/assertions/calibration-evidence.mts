import type { AssertionContext } from "../types.ts";
import { extractTriageResult, outputText, parseExpected } from "./output.mts";

function citesPath(text: string, path: string) {
  const literal = path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // Allow checkout prefixes, line references and sentence punctuation.
  // A longer filename or directory with the same stem is a different path.
  const delimiter = String.raw`[\s\x60'")\]}>,;!?]`;
  const line = String.raw`(?::\d+(?:[:-]\d+)?|#L\d+(?:-L?\d+)?)`;
  return new RegExp(
    String.raw`(?:^|[\s\x60'"(\[{</\\*:])${literal}${line}?\*{0,2}[.:]?(?:$|${delimiter})`,
    "iu",
  ).test(text);
}

function stringValues(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (!value || typeof value !== "object") return [];
  return Object.values(value).flatMap(stringValues);
}

export default (output: unknown, context: AssertionContext) => {
  const expectedTerms = parseExpected(
    context.vars.expected_evidence_terms,
    true,
  );
  if (expectedTerms.length === 0) {
    return {
      pass: true,
      score: 1,
      reason: "No required calibration evidence terms were configured.",
    };
  }

  const text = outputText(output);
  // A path may end at a quote or newline escaped inside the JSON result.
  // Keep checking the prose too, including answers without a JSON block.
  let result;
  try {
    result = extractTriageResult(text);
  } catch {
    // The triage I/O assertion handles missing or invalid results.
  }
  const citations = [text, ...stringValues(result)].join("\n");
  const missingTerms = expectedTerms.filter(
    (term) => !citesPath(citations, term),
  );

  return {
    pass: missingTerms.length === 0,
    score: (expectedTerms.length - missingTerms.length) / expectedTerms.length,
    reason:
      missingTerms.length === 0
        ? "All required calibration evidence terms were cited."
        : `Missing required calibration evidence terms: ${missingTerms.join(", ")}`,
  };
};
