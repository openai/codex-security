import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { SCAN_SEVERITIES, ScanSettingsSchema } from "./scan-settings.js";
import { recoveredScanCost } from "./scan-cost-schema.js";
import type { FindingSearchScope } from "./finding-retrieval.js";
import type { CustomPublicationResult } from "./custom-publish.js";

const ids = z.array(z.string());
const text = z.string().optional();
const findingState = z.object({
  scanId: z.string(),
  targetId: z.string(),
  status: z.enum(["open", "closed"]),
  confirmedInLatestScan: z.boolean(),
});
const findingHistory = z.object({
  knownSince: z.string(),
  knownScanIds: ids,
  matchedFindingIds: ids,
});

// Preserve exact optional properties in the public type while accepting undefined in JS.
export type RepositoryFindingMetadata = z.infer<typeof findingState> &
  Partial<z.infer<typeof findingHistory>>;

const repositoryFindingSchema = z.looseObject({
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
  ...findingState.shape,
  ...findingHistory.partial().shape,
});

export const scanMetadataSchema = z.object({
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
  repositoryFindings: z.array(repositoryFindingSchema).readonly().optional(),
});
export type ScanMetadata = z.infer<typeof scanMetadataSchema>;

const publish: z.ZodType<
  Pick<
    CustomPublicationResult,
    "scanId" | "repositoryId" | "findingIds" | "findingCount"
  >
> = z
  .looseObject({
    scanId: z.string(),
    repositoryId: z.string(),
    findingIds: ids,
    findingCount: z.int().nonnegative(),
    dryRun: z.never().optional(),
  })
  .refine((receipt) => receipt.findingCount === receipt.findingIds.length);
const deduplicationResult = z.object({
  uniqueFindingIds: ids,
  duplicateGroups: z.array(ids),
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
export type DedupeResult = z.output<typeof deduplicationResult>;
export const DeduplicateScanResultSchema = deduplicationResult.extend({
  scanId: z.string(),
  scanRepresentativeFindingIds: ids,
});
// Early receipts omitted scan-local representatives, which can be derived on replay.
const dedupe = DeduplicateScanResultSchema.partial({
  scanRepresentativeFindingIds: true,
}).refine(
  ({ scanRepresentativeFindingIds, uniqueFindingIds }) =>
    scanRepresentativeFindingIds === undefined ||
    scanRepresentativeFindingIds.length === uniqueFindingIds.length,
);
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
  const unfinished = z.object({ result: result.optional() });
  return z.discriminatedUnion("status", [
    unfinished.extend({ status: z.literal("pending") }),
    unfinished.extend({ status: z.literal("running"), previousError: text }),
    unfinished.extend({ status: z.literal("failed"), error: z.string() }),
    z.object({ status: z.literal("completed"), result }),
  ]);
}

export const workflowStages = z.object({
  scan: stage(scanMetadataSchema.nullable()),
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
// Bulk recovery retains workbench usage metadata in its journal.
export const recoveredUsage = z
  .object({
    coverage: z.enum(["complete", "partial", "unavailable"]).optional(),
    warnings: z.array(z.string()).optional(),
  })
  .catchall(z.json())
  .nullish();

const scope: z.ZodType<FindingSearchScope> = z.union([
  z.strictObject({ repositoryId: z.string().min(1) }),
  z.strictObject({ allRepositories: z.literal(true) }),
]);
const workflowBinding = z.object({
  repositoryPath: text,
  scanRequestDigest: text,
  scanId: text,
  scanDir: text,
  artifactDigest: text,
  destination: text,
  scope: scope.optional(),
});
export type WorkflowBinding = z.output<typeof workflowBinding>;
export type WorkflowState = z.output<typeof workflowReceipt>;
export const workflowReceipt = z
  .looseObject({
    id: z.string(),
    ...workflowBinding.shape,
    recordedCost: recoveredScanCost.nullable().optional(),
    stages: workflowStages,
  })
  .refine(({ scanId, stages: { publish, dedupe } }) => {
    const scanIds = [scanId, publish.result?.scanId, dedupe.result?.scanId];
    return new Set(scanIds.filter((id) => id !== undefined)).size <= 1;
  });
export type WorkflowStages = z.output<typeof workflowStages>;
export type WorkflowReceipts = {
  [K in keyof WorkflowStages]: Exclude<WorkflowStages[K]["result"], undefined>;
};
