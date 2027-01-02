import { expect, test } from "bun:test";
import {
  reviewSeverity,
  type SeverityDecision,
} from "../src/severity-review.js";

test.each([
  [["medium"], 0],
  [["critical", null, null], 1],
  [["low", "critical", "low"], 0],
  [[null, "informational"], 1],
  [["low", "informational"], 0],
  [["informational", "low", "medium"], 2],
  [["critical", "medium", "medium", "high", "high"], 3],
  [["high", "critical"], 1],
  [
    ["low", "low", "low", "low", "low", "high", "high", "high", "high", "high"],
    5,
  ],
] as [SeverityDecision["level"][], number][])(
  "retains the first review for the most common level, breaking ties by severity: %j",
  async (levels, winner) => {
    const answers: SeverityDecision[] = levels.map((level, i) => ({
      findingId: "finding",
      ...(level === null
        ? { decision: "excluded" as const, level, rubricLabel: null }
        : {
            decision: "assessed" as const,
            level,
            rubricLabel: `${level}-${i}`,
          }),
      rationale: `Review ${i}`,
      confidence: i === 0 ? "low" : "high",
      reviewTrigger: `Missing fact ${i}`,
    }));
    let reviews = 0;
    const result = await reviewSeverity(
      async () => answers[reviews++]!,
      levels.length,
    );
    expect(reviews).toBe(levels.length);
    expect(result).toEqual(answers[winner]!);
  },
);
