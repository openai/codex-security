import { z } from "zod";
import type { Finding } from "./models.js";

export const VALIDATION_DISPOSITIONS = [
  "reportable",
  "suppressed",
  "not_applicable",
  "deferred",
] as const;
export type ValidationDisposition = (typeof VALIDATION_DISPOSITIONS)[number];

export type FindingSearchScope =
  | { repositoryId: string; allRepositories?: never }
  | { allRepositories: true; repositoryId?: never };

const text = z.string().optional();
export const findingSearchScope: z.ZodType<FindingSearchScope> = z.union([
  z.strictObject({ repositoryId: z.string().min(1) }),
  z.strictObject({ allRepositories: z.literal(true) }),
]);
export const workflowBinding = z.strictObject({
  repositoryPath: text,
  scanRequestDigest: text,
  scanId: text,
  scanDir: text,
  artifactDigest: text,
  destination: text,
  scope: findingSearchScope.optional(),
});
export type WorkflowBinding = z.output<typeof workflowBinding>;

export const workflowSourceSchema = z.looseObject({
  repository: z.string(),
  revision: z.string(),
  refsDigest: z.string(),
  content: z.string(),
  privateStatePaths: z.array(z.string()).optional(),
});
export type WorkflowSource = z.infer<typeof workflowSourceSchema>;

export const workflowReviewBindingSchema = z.object({
  version: z.int().positive(),
  codexVersion: z.string(),
  source: workflowSourceSchema,
  // Scan validation has no repository scope. Older single-repository
  // requests explicitly set allRepositories to false.
  scope: z.union([
    z.strictObject({
      repositoryId: z.string().min(1).optional(),
      allRepositories: z.literal(false).optional(),
    }),
    z.strictObject({
      repositoryId: z.never().optional(),
      allRepositories: z.literal(true),
    }),
  ]),
  scanId: z.string().nullable().optional(),
  stage: z.string().optional(),
  model: z.string(),
  effort: z.string(),
  settingsDigest: z.string().optional(),
  promptDigest: z.string(),
  contractDigest: z.string(),
});
export type WorkflowReviewBinding = z.infer<typeof workflowReviewBindingSchema>;

export interface FindingSourceSnapshot {
  repositoryId: string | null;
  revision: string;
  snapshotDigest: string | null;
}

export interface FindingNeighborhood<T = Finding> {
  finding: T;
  potentialDuplicates: T[];
  /** Saved storage associations, separate from model-authored finding content. */
  repositoryIds?: Record<string, string[]>;
  /** Present only when the current body matches its persisted scan occurrence. */
  sourceSnapshots?: Record<string, FindingSourceSnapshot>;
}

/** A reviewed set of duplicate findings. A finding may belong to multiple groups. */
export interface FindingDedupeGroup {
  groupId: string;
  findingIds: string[];
  createdAt: string;
}

export interface FindingEmbedding {
  model: string;
  vector: number[];
}

/** Keep the norm scaled so even subnormal embeddings retain their direction. */
export function embeddingNorm(vector: readonly unknown[], local = false) {
  let maximum = 0;
  for (const value of vector) {
    // Historical local embeddings can include booleans and exact integers.
    const number =
      local && (typeof value === "boolean" || typeof value === "bigint")
        ? Number(value)
        : value;
    if (typeof number !== "number") return;
    if (!Number.isFinite(number)) {
      if (typeof value === "bigint")
        throw new RangeError("int too large to convert to float");
      return;
    }
    maximum = Math.max(maximum, Math.abs(number));
  }
  if (maximum === 0) return;
  // Binary scaling preserves the ratios used for similarity threshold decisions.
  const scale = 2 ** Math.min(Math.floor(Math.log2(maximum)), 1023);
  let sum = 0;
  for (const value of vector) sum += (Number(value) / scale) ** 2;
  const norm = Math.sqrt(sum);
  if (scale * norm < Number.MAX_VALUE / 2) return { scale, norm };
  // Near overflow, a rounded sqrt/product can reject a norm that rounds to
  // MAX_VALUE. Compare exact squares in units of 2^-2148 with the overflow midpoint.
  const boundary = ((1n << 2098n) - (1n << 2044n)) ** 2n;
  const bytes = Buffer.allocUnsafe(8);
  let squares = 0n;
  for (const value of vector) {
    bytes.writeDoubleBE(Number(value));
    const bits = bytes.readBigUInt64BE();
    const exponent = Number((bits >> 52n) & 0x7ffn);
    const significand =
      (bits & ((1n << 52n) - 1n)) | (exponent === 0 ? 0n : 1n << 52n);
    squares +=
      (significand * significand) <<
      BigInt(exponent === 0 ? 0 : 2 * (exponent - 1));
    if (squares >= boundary) return;
  }
  return { scale, norm };
}

export interface EmbeddedFinding<T = Finding> {
  finding: T;
  embedding: FindingEmbedding;
}

export interface FindingsPage {
  findings: Finding[];
  limit: number;
  offset: number;
  total: number;
  nextOffset: number | null;
}

export type StoreCommand<Input, Output> = { input: Input; output: Output };

type DedupeGroups = { groups: FindingDedupeGroup[] };
type LocalCache = { cacheKeys?: Record<string, string> };

/** Shared requests and successful replies for the findings store. */
export interface FindingStoreCommands {
  "database-info": StoreCommand<undefined, { databasePath: string }>;
  "store-findings": StoreCommand<
    { entries: readonly EmbeddedFinding[]; repositoryId?: string },
    { findingIds: string[] }
  >;
  "list-stored-findings": StoreCommand<
    Pick<FindingsPage, "limit" | "offset">,
    FindingsPage
  >;
  "find-potential-duplicates": StoreCommand<
    { findingId: string; scope: FindingSearchScope } & LocalCache,
    FindingNeighborhood
  >;
  "store-dedupe-groups": StoreCommand<
    { groups: readonly string[][]; scope?: FindingSearchScope } & LocalCache,
    DedupeGroups
  >;
  "list-dedupe-groups": StoreCommand<{ findingId: string }, DedupeGroups>;
}
