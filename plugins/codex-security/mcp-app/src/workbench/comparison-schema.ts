import { z } from "zod";
import { hasRequiredFindingText } from "../contract-values.ts";

const text = z
  .string()
  .refine((value) => hasRequiredFindingText(value) && value.isWellFormed());
const confidence = z.literal("high");
export const matchIds = {
  beforeOccurrenceIds: z.array(z.string()).min(1),
  afterOccurrenceIds: z.array(z.string()).min(1),
};

function pairs(reason: z.ZodString, id = z.string()) {
  const pair = z.strictObject({
    beforeOccurrenceId: id,
    afterOccurrenceId: id,
    reason,
  });
  return { uncertain: z.array(pair), related: z.array(pair).exactOptional() };
}

const reason = text.min(1).refine((value) => value.trim().length > 0);
export const comparisonSchema = z.strictObject({
  matches: z.array(z.strictObject({ ...matchIds, confidence, reason })),
  ...pairs(reason),
});
// Saved matches allow extensions and diagnose missing confidence or reason before bad IDs.
export const savedComparison = z.strictObject({
  matches: z.array(z.looseObject({ confidence, reason: text, ...matchIds })),
  ...pairs(text, text),
});
export type Comparison = z.infer<typeof comparisonSchema>;

export function comparisonIssue(
  input: Record<"before" | "after", ReadonlyMap<string, unknown>>,
  response: Comparison,
  allowHistoricalUncertainty = false,
): { kind: keyof Comparison; message: string } | undefined {
  // Occurrence IDs are primary keys in storage and globally unique in SDK inputs.
  const matched = new Map<string, number>();
  for (const [group, match] of response.matches.entries()) {
    for (const side of ["before", "after"] as const) {
      for (const id of match[`${side}OccurrenceIds`]) {
        if (!input[side].has(id))
          return {
            kind: "matches",
            message: `Scan comparison referenced an unknown ${side} occurrence.`,
          };
        if (matched.has(id))
          return {
            kind: "matches",
            message: `Scan comparison matched a ${side} occurrence more than once.`,
          };
        matched.set(id, group);
      }
    }
  }

  const pairs = new Set<string>();
  for (const kind of ["uncertain", "related"] as const) {
    for (const candidate of response[kind] ?? []) {
      const { beforeOccurrenceId: before, afterOccurrenceId: after } =
        candidate;
      const pair = JSON.stringify([before, after]);
      const duplicate = pairs.has(pair);
      const beforeGroup = matched.get(before);
      const afterGroup = matched.get(after);
      const conflicts =
        kind === "uncertain"
          ? beforeGroup !== undefined ||
            (!allowHistoricalUncertainty && afterGroup !== undefined)
          : beforeGroup !== undefined && beforeGroup === afterGroup;
      if (
        !input.before.has(before) ||
        !input.after.has(after) ||
        conflicts ||
        duplicate
      )
        return {
          kind,
          message:
            kind === "uncertain" && duplicate
              ? "Scan comparison returned a duplicate uncertain pair."
              : `Scan comparison returned an invalid ${kind} pair.`,
        };
      pairs.add(pair);
    }
  }
}
