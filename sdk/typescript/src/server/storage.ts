import type {
  EmbeddedFinding,
  FindingDedupeGroup,
  FindingNeighborhood,
  FindingSearchScope,
  FindingsPage,
} from "../finding-store.js";

export type {
  EmbeddedFinding,
  FindingEmbedding,
  FindingsPage,
} from "../finding-store.js";

export interface FindingsStore {
  initialize(): Promise<void>;
  insert(
    entries: readonly EmbeddedFinding[],
    repositoryId?: string,
  ): Promise<string[]>;
  list(page: { limit: number; offset: number }): Promise<FindingsPage>;
  storeDedupeGroups(groups: readonly string[][]): Promise<FindingDedupeGroup[]>;
  listDedupeGroups(findingId: string): Promise<FindingDedupeGroup[]>;
  findPotentialDuplicates(
    findingId: string,
    scope: FindingSearchScope,
  ): Promise<FindingNeighborhood>;
}
