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
