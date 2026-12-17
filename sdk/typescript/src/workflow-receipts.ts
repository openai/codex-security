import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { SCAN_SEVERITIES, ScanSettingsSchema } from "./scan-settings.js";
import type { ScanResultOptions } from "./result.js";
import type { CustomPublicationResult } from "./custom-publish.js";
import type { DeduplicateScanResult } from "./deduplication/scan.js";

export type ScanMetadata = Pick<
  ScanResultOptions,
  | "threadId"
  | "turnResult"
  | "requestedCyberAccessProgram"
  | "sarifPath"
  | "repositoryFindings"
  | "ownerSuggestionsPath"
  | "ownerSuggestionsError"
>;

// Early receipts omitted scan-local representatives. The caller can derive
// them from the verified findings even when replaying a pending group write.
type DedupeReceipt = Omit<
  DeduplicateScanResult,
  "scanRepresentativeFindingIds"
> & {
  scanRepresentativeFindingIds?: string[];
};
export type WorkflowReceipts = {
  scan: ScanMetadata | null;
  publish: Pick<
    CustomPublicationResult,
    "scanId" | "repositoryId" | "findingIds" | "findingCount"
  >;
  dedupe: DedupeReceipt;
};

const ids = z.array(z.string());
const text = z.string().optional();
const scan = z
  .object({
    threadId: z.string(),
    turnResult: z.looseObject({
      id: text,
      status: text,
      model: text,
      durationMs: z.number().optional(),
      finalResponse: text,
      bedrockRegion: z.string().nullable().optional(),
      pricingContext: z
        .discriminatedUnion("provider", [
          z.object({
            provider: z.literal("amazon-bedrock"),
            region: z.string().nullable(),
          }),
          z.object({
            provider: z.literal("gcp"),
            managedEndpoint: z.boolean().optional(),
          }),
        ])
        .optional(),
    }),
    requestedCyberAccessProgram: ScanSettingsSchema.shape.cyberAccessProgram,
    sarifPath: z.string().nullable().optional(),
    ownerSuggestionsPath: text,
    ownerSuggestionsError: text,
    repositoryFindings: z
      .array(
        z.looseObject({
          findingId: z.string(),
          occurrenceId: z.string(),
          title: z.string(),
          summary: z.string(),
          severity: z.looseObject({
            level: z.enum(SCAN_SEVERITIES),
            score: z.number().optional(),
            scoringSystem: text,
            vector: text,
            rationale: text,
            changeConditions: text,
          }),
          scanId: z.string(),
          targetId: z.string(),
          status: z.enum(["open", "closed"]),
          confirmedInLatestScan: z.boolean(),
          knownSince: text,
          knownScanIds: ids.optional(),
          matchedFindingIds: ids.optional(),
        }),
      )
      .optional(),
  })
  .nullable();

const publish: z.ZodType<WorkflowReceipts["publish"]> = z
  .looseObject({
    scanId: z.string(),
    repositoryId: z.string(),
    findingIds: ids,
    findingCount: z.int().nonnegative(),
  })
  .refine((receipt) => receipt.findingCount === receipt.findingIds.length);
const dedupe = z.object({
  scanId: z.string(),
  uniqueFindingIds: ids,
  duplicateGroups: z.array(ids),
  scanRepresentativeFindingIds: ids.optional(),
  deduplicationStatus: z.enum(["completed", "completed_with_refusals"]),
  refusals: z
    .array(
      z.object({
        decision: z.literal("NO_DECISION"),
        stage: z.enum(["screening", "pair-review"]),
        model: z.string(),
        findingIds: ids,
        reason: z.string(),
      }),
    )
    .optional(),
});
const pendingWrite = z.object({
  groups: z.array(ids),
  local: z
    .object({
      inputDigest: z.string(),
      source: z.looseObject({ privateStatePaths: ids.optional() }),
      gitDisabled: z.boolean().optional(),
    })
    .optional(),
});
export type DedupePendingWrite = z.input<typeof pendingWrite>;

function stage<T extends z.ZodType>(result: T) {
  return z.discriminatedUnion("status", [
    z.object({ status: z.literal("pending"), result: result.optional() }),
    z.object({
      status: z.literal("running"),
      previousError: text,
      result: result.optional(),
    }),
    z.object({
      status: z.literal("failed"),
      error: z.string(),
      result: result.optional(),
    }),
    z.object({ status: z.literal("completed"), result }),
  ]);
}

export const workflowStages = z.object({
  scan: stage(scan),
  publish: stage(publish),
  dedupe: stage(dedupe)
    .and(z.object({ pendingWrite: pendingWrite.optional() }))
    .refine(
      ({ pendingWrite, result, status }) =>
        !pendingWrite ||
        (status !== "completed" &&
          result !== undefined &&
          isDeepStrictEqual(result.duplicateGroups, pendingWrite.groups)),
    ),
});
export type WorkflowStages = z.output<typeof workflowStages>;
