import type { StoredFinding } from "./finding-schema.js";
import { SCAN_SEVERITIES } from "../scan-settings.js";
import { findingGroupRoots } from "../finding-catalogue.js";
import type { Finding } from "../models.js";
import type { DedupeResult } from "../workflow-receipts.js";
import type { FindingNeighborhood } from "../finding-store.js";
import { CodexSecurityError, DeduplicationReviewError } from "../errors.js";
import {
  pairKey,
  screeningPairSlot,
  type DeduplicationReviewer,
  type GroupingDecision,
  type ScreeningResult,
} from "./deduplication-reviewer.js";

export const DEFAULT_DEDUPE_CONCURRENCY = 8;

// Historical records without a severity sort after rated findings.
function severityRank({ severity }: Pick<StoredFinding, "severity">) {
  return severity
    ? SCAN_SEVERITIES.indexOf(severity.level)
    : SCAN_SEVERITIES.length;
}

export function deduplicationConcurrency(
  concurrency = DEFAULT_DEDUPE_CONCURRENCY,
): number {
  if (!Number.isSafeInteger(concurrency) || concurrency < 1)
    throw new CodexSecurityError(
      "concurrency must be a positive safe integer.",
    );
  return concurrency;
}

type Job = () => Promise<void>;

async function runQueued(
  pending: Job[],
  ready: Job[],
  concurrency: number,
  signal?: AbortSignal,
): Promise<void> {
  // Pop the fixed batch in input order without shifting every remaining job.
  pending.reverse();
  let failure: { error: unknown } | undefined;
  await new Promise<void>((resolve, reject) => {
    let running = 0;
    async function run(job: Job): Promise<void> {
      try {
        await job();
      } catch (error) {
        failure ??= { error };
      } finally {
        running--;
        pump();
      }
    }
    function pump(): void {
      while (
        failure === undefined &&
        !signal?.aborted &&
        running < concurrency
      ) {
        const job = ready.shift() ?? pending.pop();
        if (job === undefined) break;
        running++;
        void run(job).catch(reject);
      }
      // An active producer can still enqueue work. After failure, drain active
      // jobs so successful reviews can finish saving their checkpoints.
      if (running === 0) resolve();
    }
    pump();
  });
  signal?.throwIfAborted();
  if (failure !== undefined) throw failure.error;
}

type Refusal = NonNullable<DedupeResult["refusals"]>[number];
export interface DeduplicationRefusal extends Refusal {
  /** For screening, the first finding is the anchor and the rest are its candidates. */
  findingIds: string[];
}
export interface DeduplicationResult extends Omit<DedupeResult, "refusals"> {
  /** Refused reviews are kept separate without claiming a DISTINCT verdict. */
  refusals?: DeduplicationRefusal[];
}

/** @internal */
export interface ContradictionGroupingMetrics {
  candidateEvaluations: number;
  conflictNeighborChecks: number;
}

/** Greedily retain the best-supported legal merges, using input order for ties. */
/** @internal */
export function contradictionFreeSubgroups(
  findingIds: readonly string[],
  samePairs: readonly (readonly [string, string])[],
  distinctPairs: readonly (readonly [string, string])[],
  signal?: AbortSignal,
  metrics?: ContradictionGroupingMetrics,
): string[][] {
  type Cluster = {
    index: number;
    members: string[];
    support: Map<Cluster, number> | null;
    conflicts: Set<Cluster> | null;
  };
  const clusters = new Map<string, Cluster>();
  for (const [index, id] of findingIds.entries())
    clusters.set(id, { index, members: [id], support: null, conflicts: null });
  // Repeated IDs retain their first map position but take their last index.
  const inIndexOrder = clusters.size === findingIds.length;
  let maxGain = 0;
  for (const [a, b] of samePairs) {
    const left = clusters.get(a)!;
    const right = clusters.get(b)!;
    const weight = (left.support?.get(right) ?? 0) + 1;
    maxGain = Math.max(maxGain, weight);
    (left.support ??= new Map()).set(right, weight);
    (right.support ??= new Map()).set(left, weight);
  }
  for (const [a, b] of distinctPairs) {
    const left = clusters.get(a)!;
    const right = clusters.get(b)!;
    (left.conflicts ??= new Set()).add(right);
    (right.conflicts ??= new Set()).add(left);
  }

  // Conflicts inherited from one side can block support on the other.
  function blocked({ conflicts }: Cluster, right: Cluster): number {
    if (!conflicts) return 0;
    let weight = 0;
    // Intersect the smaller collection with the larger one.
    const support = right.support!;
    if (support.size < conflicts.size) {
      for (const [other, gain] of support) {
        if (metrics) metrics.conflictNeighborChecks++;
        if (conflicts.has(other) && !right.conflicts?.has(other))
          weight += gain;
      }
      return weight;
    }
    for (const other of conflicts) {
      if (metrics) metrics.conflictNeighborChecks++;
      if (!right.conflicts?.has(other)) weight += support.get(other) ?? 0;
    }
    return weight;
  }
  while (true) {
    signal?.throwIfAborted();
    let best:
      { left: Cluster; right: Cluster; net: number; gain: number } | undefined;
    for (const left of clusters.values()) {
      for (const [right, gain] of left.support ?? []) {
        if (left.index >= right.index || left.conflicts?.has(right)) continue;
        if (metrics) metrics.candidateEvaluations++;
        // Equal net and gross gains imply equal blocked weight.
        const net = gain - blocked(left, right) - blocked(right, left);
        if (
          !best ||
          (net - best.net ||
            gain - best.gain ||
            best.left.index - left.index ||
            best.right.index - right.index) > 0
        )
          best = { left, right, net, gain };
      }
      // Penalties only reduce gain. Once a row reaches the upper bound,
      // later left indices lose every tie, even if the bound is stale.
      if (inIndexOrder && best?.net === maxGain) break;
    }
    if (!best)
      return [...clusters.values()]
        .filter((cluster) => cluster.members.length > 1)
        .map((cluster) => cluster.members);
    const { left, right } = best;
    for (const member of right.members) left.members.push(member);
    clusters.delete(findingIds[right.index]!);

    const support = left.support!;
    support.delete(right);
    for (const [neighbor, rightWeight] of right.support!) {
      if (neighbor === left || neighbor === right) continue;
      const weight = (support.get(neighbor) ?? 0) + rightWeight;
      maxGain = Math.max(maxGain, weight);
      support.set(neighbor, weight);
      neighbor.support!.set(left, weight).delete(right);
    }
    left.conflicts?.delete(left);
    for (const neighbor of right.conflicts ?? []) {
      if (neighbor === right) continue;
      (left.conflicts ??= new Set()).add(neighbor);
      neighbor.conflicts!.add(left).delete(right);
    }
  }
}

/** @internal */
export class FindingDeduplicator<
  T extends Pick<StoredFinding, "findingId" | "severity"> = Finding,
> {
  constructor(
    private readonly candidates: {
      potentialDuplicates(findingId: string): Promise<FindingNeighborhood<T>>;
    },
    private readonly reviewer: DeduplicationReviewer<T>,
    private readonly signal?: AbortSignal,
    private readonly concurrency = DEFAULT_DEDUPE_CONCURRENCY,
  ) {}

  async run(findingIds: readonly string[]): Promise<DeduplicationResult> {
    this.signal?.throwIfAborted();
    const concurrency = deduplicationConcurrency(this.concurrency);
    const ids = [...new Set(findingIds)];
    const findings = new Map<string, T>();
    const refusals = new Map<string, DeduplicationRefusal>();
    const recordRefusal = (error: unknown, ids: string[]): void => {
      this.signal?.throwIfAborted();
      if (
        !(error instanceof DeduplicationReviewError) ||
        error.metadata.category !== "refusal"
      )
        throw error;
      const { stage, model, reason } = error.metadata;
      refusals.set(JSON.stringify([stage, ...ids]), {
        decision: "NO_DECISION",
        stage,
        model,
        findingIds: ids,
        reason,
      });
    };
    const neighborhoods = new Array<T[]>(ids.length);
    await runQueued(
      ids.map((id, index) => async () => {
        const result = await this.candidates.potentialDuplicates(id);
        this.signal?.throwIfAborted();
        neighborhoods[index] = [
          result.finding,
          ...result.potentialDuplicates.filter(
            (other) => other.findingId !== id,
          ),
        ];
      }),
      [],
      concurrency,
      this.signal,
    );
    type Pair = {
      ids: [string, string];
      screeningApprovalsNeeded: number;
      verdict?: GroupingDecision["decision"];
    };
    const pairs = new Map<string, Pair>();
    const ready: Job[] = [];
    const pending: Job[] = [];
    // Freeze records, insertion order, and the last nominating anchor's pair
    // orientation before reviews run, preserving grouping and checkpoint inputs.
    for (const neighborhood of neighborhoods) {
      this.signal?.throwIfAborted();
      for (const finding of neighborhood)
        findings.set(finding.findingId, finding);
      if (neighborhood.length < 2) continue;
      const nominations = neighborhood.slice(1).map((neighbor) => {
        const ids: [string, string] = [
          neighborhood[0]!.findingId,
          neighbor.findingId,
        ];
        const key = pairKey(ids);
        const pair: Pair = pairs.get(key) ?? {
          ids,
          screeningApprovalsNeeded: 0,
        };
        pair.ids = ids;
        pair.screeningApprovalsNeeded++;
        pairs.set(key, pair);
        return pair;
      });
      pending.push(async () => {
        let screening: ScreeningResult;
        try {
          screening = await this.reviewer.screen(neighborhood);
        } catch (error) {
          return recordRefusal(
            error,
            neighborhood.map((finding) => finding.findingId),
          );
        }
        this.signal?.throwIfAborted();
        for (const [index, pair] of nominations.entries()) {
          // Every nomination must recommend verification. A refusal or a
          // DISTINCT decision leaves its nomination outstanding.
          const { decision } = screening.decisions[screeningPairSlot(index)]!;
          if (decision !== "SAME") continue;
          pair.screeningApprovalsNeeded--;
          if (pair.screeningApprovalsNeeded !== 0) continue;
          ready.push(async () => {
            try {
              const result = await this.reviewer.reviewPair(
                pair.ids.map((id) => findings.get(id)!),
              );
              pair.verdict = result.decision;
            } catch (error) {
              recordRefusal(error, pair.ids);
            }
          });
        }
      });
    }
    // Each screening now owns its input and can release it when it finishes.
    neighborhoods.length = 0;
    await runQueued(pending, ready, concurrency, this.signal);

    // Completion order must not change grouping ties.
    const supported: [string, string][] = [];
    const rejected: [string, string][] = [];
    for (const pair of pairs.values()) {
      this.signal?.throwIfAborted();
      if (pair.verdict === "SAME") supported.push(pair.ids);
      else rejected.push(pair.ids);
    }

    const roots = findingGroupRoots(supported);
    // Preserve finding insertion order for contradiction-grouping ties.
    const membersByRoot = Map.groupBy(findings.keys(), (id) => {
      this.signal?.throwIfAborted();
      return roots.get(id);
    });
    membersByRoot.delete(undefined);
    const supportedByRoot = Map.groupBy(supported, ([left]) => roots.get(left));
    const rejectedByRoot = Map.groupBy(
      rejected.filter(
        ([left, right]) =>
          roots.has(left) && roots.get(left) === roots.get(right),
      ),
      ([left]) => roots.get(left),
    );

    const selected = new Set(ids);
    const duplicateGroups: string[][] = [];
    const canonical = new Map<string, string>();
    for (const [componentRoot, members] of membersByRoot) {
      this.signal?.throwIfAborted();
      const conflicts = rejectedByRoot.get(componentRoot);
      const groups =
        conflicts === undefined
          ? [members]
          : contradictionFreeSubgroups(
              members,
              supportedByRoot.get(componentRoot)!,
              conflicts,
              this.signal,
            );
      for (const group of groups) {
        if (!group.some((member) => selected.has(member))) continue;
        group.sort(
          (left, right) =>
            severityRank(findings.get(left)!) -
              severityRank(findings.get(right)!) ||
            (left < right ? -1 : left > right ? 1 : 0),
        );
        duplicateGroups.push(group);
        for (const member of group) canonical.set(member, group[0]!);
      }
    }
    return {
      uniqueFindingIds: [...new Set(ids.map((id) => canonical.get(id) ?? id))],
      duplicateGroups,
      deduplicationStatus:
        refusals.size > 0 ? "completed_with_refusals" : "completed",
      ...(refusals.size > 0
        ? {
            refusals: [...refusals.entries()]
              .sort(([left], [right]) =>
                left < right ? -1 : left > right ? 1 : 0,
              )
              .map(([, refusal]) => refusal),
          }
        : {}),
    };
  }
}
