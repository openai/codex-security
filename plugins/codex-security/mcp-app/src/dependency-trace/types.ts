import type { TraceRequest } from "./schema.ts";
import type { DiscoveryOmission } from "./discovery-scope.ts";
export type { TraceRequest };

export type TraceScope = Pick<
  TraceRequest,
  | "package"
  | "symbol"
  | "source_symbol"
  | "source_terms"
  | "rules"
  | "version"
  | "files"
> & { path?: string } & (
    | { kind: "search" | "manifests" | "file" | "catalog" }
    | { kind: "source_batch"; files: string[] }
  );

/** A name in the provider's domain. Scope disambiguates local names. */
export interface TraceEntity {
  kind: string;
  name: string;
  scope?: string;
}

/** One normalized sampled execution witness. Frames are ordered root first. */
export interface TraceObservation {
  id: string;
  kind: "sampled_stack";
  scope: Record<string, unknown>;
  frames: TraceEntity[];
}

export interface RuleExecution {
  id: string;
  configSha256: string;
  config: { rules: Record<string, unknown>[] };
  engine: string;
  taintIntrafile: boolean;
}

export type ReplayExecution = Pick<RuleExecution, "id" | "config">;

interface RuleProvenance {
  ruleExecutionId?: string;
  nativeRuleId?: string;
}

export interface TraceStep extends RuleProvenance {
  from: TraceEntity;
  relation: string;
  /** Only present when the provider identifies a target entity. */
  to?: TraceEntity;
  /** Local names observed at an unresolved call or flow site. */
  calleeText?: string;
  sourceText?: string;
}

export interface TraceEvidence {
  step: TraceStep;
  source: string;
  line?: number;
  match?: NativeMatch;
}

/** The native match range, without widening a focused match to its call. */
export interface NativeMatch extends RuleProvenance {
  start: { line: number; col: number; offset: number };
  end: { line: number; col: number; offset: number };
}

/** A literal search hit. Directory discovery may only know its path. */
export interface TextMatch extends RuleProvenance {
  source: string;
  text: string;
  line?: number;
}

export interface ScopeResult {
  ruleExecution?: RuleExecution;
  /** Identity of the exact input analyzed, for reuse within this check. */
  fingerprint?: string;
  evidence: TraceEvidence[];
  textMatches?: TextMatch[];
  omissions?: DiscoveryOmission[];
  next: TraceScope[];
  complete: boolean;
  reason?: string;
}

// Additional text leads can arrive incrementally, but never introduce hops.
export type PublishDiscovery = (hit: TextMatch | DiscoveryOmission) => void;
export type DiscoverText = (
  publish: PublishDiscovery,
) => Promise<Pick<ScopeResult, "complete" | "reason">>;
export type DeferDiscovery = (work: DiscoverText) => void;

export interface Discovery {
  publish: PublishDiscovery;
  defer: DeferDiscovery;
}

export interface TraceProvider {
  close?(): void;
  run(
    scope: TraceScope,
    signal: AbortSignal,
    discovery?: Discovery,
  ): Promise<ScopeResult>;
  fingerprint?(
    scope: TraceScope,
    signal: AbortSignal,
  ): Promise<string | undefined>;
}

export interface TraceCache {
  read(key: string): ScopeResult | undefined;
  store(key: string, result: ScopeResult): void;
  clear(): void;
}

export interface TraceResult {
  /** Search coverage only. A completed search need not establish reachability. */
  complete: boolean;
  limits: string[];
  scopes: (Omit<ScopeResult, "next" | "fingerprint"> & {
    scope: TraceScope;
    hops: number;
  })[];
  /** Sample of the next lookups that did not fit the hop budget. */
  frontier: TraceScope[];
}
