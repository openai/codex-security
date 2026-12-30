import * as z from "zod/v4";
import { costCounts, scanCostEstimate, withinInput } from "../scan-cost-schema";
import { isRecord } from "../record";
import type { mergeScanUsageFields } from "./usage-merge";
import {
  hasTokenBreakdown,
  parseUsageJson,
  timestamp,
  tokenFields,
  UsageError,
} from "./usage-values";

export const costWarning = "cost_estimate_covers_earlier_usage";
const integer = z.int();
const count = integer.nonnegative();
const instant = z.string().refine((value) => timestamp(value) !== undefined);
const identity = z.string().min(1);
const unique = (values: string[]) => values.length === new Set(values).size;
const rateWindow = z
  .strictObject({
    usedPercent: z.number(),
    windowMinutes: integer.nullable(),
    resetsAt: integer.nullable(),
  })
  .nullable();
const rateLimit = z.strictObject({
  limitId: z.string(),
  observedAt: instant,
  primary: rateWindow,
  secondary: rateWindow,
});
export type RateLimit = z.infer<typeof rateLimit>;
const shared = {
  source: z.enum(["codex_rollout", "codex_runtime"]),
  completion: z
    .strictObject({
      threadId: identity,
      turnId: identity,
      finalized: z.boolean(),
    })
    .optional(),
  warnings: z
    .array(z.string().regex(/^[a-z][a-z0-9_]{0,63}$/u))
    .refine(unique)
    .optional(),
  accountRateLimits: z.array(rateLimit).optional(),
};
const unavailable = z.strictObject({
  ...shared,
  coverage: z.literal("unavailable"),
  threadCount: z.literal(0),
});
const role = z.strictObject({
  ...costCounts,
  totalTokens: count,
  reasoningOutputTokens: count,
  threadCount: count,
  cacheWriteInputTokensReported: z.boolean().optional(),
});
const measured = z
  .strictObject({
    ...shared,
    ...role.shape,
    threadCount: integer.positive(),
    missingThreadCount: count.optional(),
    coverage: z.enum(["partial", "complete"]),
    coverageScope: z.array(identity).refine(unique).optional(),
    observedAt: instant.optional(),
    tokensObservedAt: instant.optional(),
    tokensUpdatedAt: instant.optional(),
    window: z
      .strictObject({ startedAt: instant, endedAt: instant })
      .refine(
        ({ startedAt, endedAt }) =>
          timestamp(startedAt)! <= timestamp(endedAt)!,
      )
      .optional(),
    byRole: z.strictObject({ parent: role, workers: role }).optional(),
  })
  .refine(withinInput)
  .refine((usage) => {
    const {
      byRole,
      coverage,
      missingThreadCount,
      warnings = [],
      completion,
    } = usage;
    if (
      byRole &&
      [...tokenFields, "threadCount" as const].some(
        (key) => byRole.parent[key] + byRole.workers[key] !== usage[key],
      )
    )
      return false;
    return coverage === "complete"
      ? !missingThreadCount &&
          completion?.finalized !== false &&
          warnings.every((item) => item === costWarning)
      : Boolean(missingThreadCount || warnings.length);
  });
const stored = z
  .strictObject({
    usage: z.discriminatedUnion("coverage", [unavailable, measured]),
    cost: scanCostEstimate.optional(),
    costObservedAt: instant.optional(),
  })
  .refine(
    (value) => value.costObservedAt === undefined || value.cost !== undefined,
  );

// Limit each incoming receipt. Stored diagnostics can span multiple receipts.
const incoming = stored.refine(({ usage }) => {
  if ((usage.warnings?.length ?? 0) > 32) return false;
  if (usage.coverage === "unavailable") return true;
  // The measured schema already requires the roles to sum to the subtotal.
  return usage.byRole
    ? Object.values(usage.byRole).every(hasTokenBreakdown)
    : hasTokenBreakdown(usage);
});

export function parseScanCost(value?: string): {
  cost?: Record<string, unknown>;
  usage?: Record<string, unknown>;
} {
  if (value === undefined) return {};
  let parsed: unknown;
  try {
    if (value.startsWith("\ufeff")) throw new SyntaxError();
    parsed = parseUsageJson(value, true);
  } catch (error) {
    if (error instanceof UsageError) throw error;
    throw new Error("Scan cost must be a valid JSON object.");
  }
  if (isRecord(parsed) && "usage" in parsed) {
    if ("costObservedAt" in parsed)
      throw new Error("Scan cost includes invalid measured token usage.");
    if (!incoming.safeParse(parsed).success) throw new UsageError();
    return parsed;
  }
  if (!isRecord(parsed) || !scanCostEstimate.safeParse(parsed).success)
    throw new Error(
      "Scan cost must include a model, nonnegative token counts, and an estimated USD amount.",
    );
  return { cost: parsed };
}

export function encodeScanCost(
  fields: ReturnType<typeof mergeScanUsageFields>,
): string {
  if (!stored.safeParse(fields).success) throw new UsageError();
  return JSON.stringify(fields);
}
