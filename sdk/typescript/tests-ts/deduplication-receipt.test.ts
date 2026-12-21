import { expect, expectTypeOf, test } from "bun:test";
import type {
  DeduplicateScanResult,
  DeduplicationRefusal,
} from "../src/index.js";
import type { DeduplicationReviewStage } from "../src/errors.js";
import {
  DeduplicateScanResultSchema,
  workflowStages,
} from "../src/workflow-receipts.js";

test("saved refusals keep their public stage and legacy representative semantics", () => {
  expectTypeOf<
    DeduplicationRefusal["stage"]
  >().toEqualTypeOf<DeduplicationReviewStage>();
  const result = {
    scanId: "s",
    uniqueFindingIds: ["a"],
    scanRepresentativeFindingIds: ["a"],
    deduplicationStatus: "completed_with_refusals",
    duplicateGroups: [],
    refusals: [
      {
        decision: "NO_DECISION",
        stage: "screening",
        findingIds: ["a", "b"],
        model: "m",
        reason: "refusal",
      },
    ],
  } satisfies DeduplicateScanResult;
  expect(DeduplicateScanResultSchema.parse(result)).toEqual(result);
  const { scanRepresentativeFindingIds: _, ...legacy } = result;
  expect(DeduplicateScanResultSchema.safeParse(legacy).success).toBe(false);
  expect(
    workflowStages.shape.dedupe.parse({ status: "completed", result: legacy })
      .result,
  ).toEqual(legacy);
  expect(
    DeduplicateScanResultSchema.safeParse({
      ...result,
      refusals: [{ ...result.refusals[0], stage: "unknown" }],
    }).success,
  ).toBe(false);
});
