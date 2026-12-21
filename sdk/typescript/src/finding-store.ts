/* Generated from plugin finding-store.ts. Run `pnpm generate:models`. */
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
    { groups: readonly string[][] } & LocalCache,
    DedupeGroups
  >;
  "list-dedupe-groups": StoreCommand<{ findingId: string }, DedupeGroups>;
}
