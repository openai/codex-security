/* Generated from plugin finding-store.ts. Run `pnpm generate:models`. */
import type { Finding } from "./models.js";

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

export interface EmbeddedFinding {
  finding: Finding;
  embedding: FindingEmbedding;
}

export interface FindingsPage {
  findings: Finding[];
  limit: number;
  offset: number;
  total: number;
  nextOffset: number | null;
}

type DedupeGroups = { groups: FindingDedupeGroup[] };

/** Shared requests and successful replies for the findings store. */
export interface FindingStoreCommands {
  "database-info": { input: undefined; output: { databasePath: string } };
  "store-findings": {
    input: { entries: readonly EmbeddedFinding[]; repositoryId?: string };
    output: { findingIds: string[] };
  };
  "list-stored-findings": {
    input: Pick<FindingsPage, "limit" | "offset">;
    output: FindingsPage;
  };
  "find-potential-duplicates": {
    input: {
      findingId: string;
      scope: FindingSearchScope;
      cacheKeys?: Record<string, string>;
    };
    output: FindingNeighborhood;
  };
  "store-dedupe-groups": {
    input: { groups: readonly string[][]; cacheKeys?: Record<string, string> };
    output: DedupeGroups;
  };
  "list-dedupe-groups": {
    input: { findingId: string };
    output: DedupeGroups;
  };
}
