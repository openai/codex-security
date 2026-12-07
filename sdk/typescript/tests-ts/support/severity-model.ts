import { recordingCodex } from "./codex.js";

type Input = {
  rubric: string[];
  knowledgeBase: string[] | null;
  finding: { findingId: string };
};

export function severityInput({ prompt }: { prompt: string }): Input {
  return JSON.parse(prompt.split("\n\n").at(-1)!);
}

export function severityModel(
  response:
    | string
    | Record<string, unknown>
    | ((ordinal: number, id: string) => unknown),
) {
  return recordingCodex((ordinal: number, prompt: string) =>
    typeof response === "function"
      ? response(ordinal, severityInput({ prompt }).finding.findingId)
      : response,
  );
}

export function assessment(findingId: string, level: string | null) {
  return {
    findingId,
    decision: level === null ? "excluded" : "assessed",
    level,
    rubricLabel: level?.toUpperCase() ?? null,
    rationale:
      level === null
        ? "Administrative record"
        : "Only bounded impact is established.",
    confidence: "high",
    reviewTrigger: null,
  };
}
