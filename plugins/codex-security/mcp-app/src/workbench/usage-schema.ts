import * as z from "zod/v4";
import { isRecord } from "../record";
import type { mergeScanUsageFields } from "./usage-merge";
import {
  parseUsageJson,
  timestamp,
  tokenFields,
  UsageRequiresPython,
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
    .max(32)
    .refine(unique)
    .optional(),
  accountRateLimits: z
    .array(
      z.strictObject({
        limitId: z.string(),
        observedAt: instant,
        primary: rateWindow,
        secondary: rateWindow,
      }),
    )
    .optional(),
};
const unavailable = z.strictObject({
  ...shared,
  coverage: z.literal("unavailable"),
  threadCount: z.literal(0),
});
const counts = {
  inputTokens: count,
  cachedInputTokens: count,
  cacheWriteInputTokens: count,
  outputTokens: count,
};
const withinInput = (value: {
  inputTokens: number;
  cachedInputTokens: number;
  cacheWriteInputTokens: number;
}) =>
  value.cachedInputTokens + value.cacheWriteInputTokens <= value.inputTokens;
const role = z.strictObject({
  ...counts,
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
// Cost estimates may carry additional pricing metadata.
const estimate = z
  .looseObject({
    ...counts,
    model: identity,
    estimatedUsd: z.number().nonnegative(),
  })
  .refine(withinInput);
export const recordedEstimate = z.object(estimate.shape).refine(withinInput);
const stored = z
  .strictObject({
    usage: z.discriminatedUnion("coverage", [unavailable, measured]),
    cost: estimate.optional(),
    costObservedAt: instant.optional(),
  })
  .refine(
    (value) => value.costObservedAt === undefined || value.cost !== undefined,
  );

export function parseScanCost(value?: string): {
  cost?: Record<string, unknown>;
  usage?: Record<string, unknown>;
} {
  if (value === undefined) return {};
  let parsed: unknown;
  try {
    if (value.startsWith("\ufeff")) throw new SyntaxError();
    parsed = parseUsageJson(Buffer.from(value), true);
  } catch (error) {
    if (error instanceof UsageRequiresPython) throw error;
    throw new Error("Scan cost must be a valid JSON object.");
  }
  if (isRecord(parsed) && "usage" in parsed) {
    if ("costObservedAt" in parsed)
      throw new Error("Scan cost includes invalid measured token usage.");
    // Some older Python timestamps cannot be represented by this parser.
    if (!stored.safeParse(parsed).success) throw new UsageRequiresPython();
    return parsed;
  }
  if (!isRecord(parsed) || !estimate.safeParse(parsed).success)
    throw new Error(
      "Scan cost must include a model, nonnegative token counts, and an estimated USD amount.",
    );
  return { cost: parsed };
}

export function encodeScanCost(
  fields: ReturnType<typeof mergeScanUsageFields>,
): string {
  if (!("usage" in fields)) throw new UsageRequiresPython();
  if (!stored.safeParse(fields).success)
    throw new Error("Scan cost includes invalid measured token usage.");
  return JSON.stringify(fields, (_key, value: unknown) => {
    if (
      typeof value === "bigint" ||
      (typeof value === "number" && !Number.isFinite(value))
    )
      throw new UsageRequiresPython();
    return value;
  });
}
