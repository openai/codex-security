import { ConfigurationError } from "./errors.js";
import type { ScanCost } from "./cost.js";
import type { ScanSettings } from "./scan-settings.js";
import { unitsToUsd, usdUnits } from "./usd.js";

export const BATCH_COST_EXHAUSTED =
  "The invocation cost limit is exhausted. No further scan attempts can start.";

export function batchScanBudget(
  share: number | undefined,
  settings: Pick<
    ScanSettings,
    "maxCostUsd" | "postScanPrompt" | "postScanPromptFile"
  >,
  perScanLimit?: number,
): {
  maxCostUsd?: number;
  skipFindingMatching?: true;
  ownerSuggestions?: false;
  onBudgetApproaching?: undefined;
} {
  // A saved approval never overrides a tighter limit on this invocation.
  const limits = [share, settings.maxCostUsd, perScanLimit].filter(
    (limit) => limit !== undefined,
  );
  const maxCostUsd = limits.length ? Math.min(...limits) : undefined;
  if (share === undefined) return { maxCostUsd };
  if (
    settings.postScanPrompt !== undefined ||
    settings.postScanPromptFile !== undefined
  )
    throw new ConfigurationError(
      "--max-total-cost cannot cover a post-scan prompt. Remove the post-scan prompt and run it separately.",
    );
  return {
    maxCostUsd,
    skipFindingMatching: true,
    ownerSuggestions: false,
    // A single-scan approval cannot increase its batch reservation.
    onBudgetApproaching: undefined,
  };
}

function usdLimit(units: bigint): number {
  if (units <= 0n) return 0;
  const usd = unitsToUsd(units);
  if (usdUnits(usd) <= units) return usd;
  // The nearest representable amount rounded up. Use its predecessor.
  const lower = usd * (1 - Number.EPSILON / 2);
  return lower < usd ? lower : usd - Number.MIN_VALUE;
}

/** Reserve before dispatch, including in-flight attempts. Charge observed overruns to the remaining pool. */
export class BatchCostPool {
  #remaining: bigint;
  readonly #roundoff: bigint;
  readonly share: number;

  constructor(totalUsd: number, slots: number) {
    this.#remaining =
      Number.isFinite(totalUsd) && totalUsd > 0 ? usdUnits(totalUsd) : 0n;
    this.share =
      Number.isInteger(slots) && slots > 0
        ? usdLimit(this.#remaining / BigInt(slots))
        : 0;
    if (this.share <= 0)
      throw new ConfigurationError(
        "The total cost limit must allow a positive USD amount per scan attempt.",
      );
    // A repeating share can leave a rounding remainder after all slots.
    this.#roundoff = this.#remaining - usdUnits(this.share) * BigInt(slots);
  }

  tryReserve(share = this.share) {
    if (this.#remaining <= this.#roundoff) return undefined;
    const maxCostUsd = Math.min(share, usdLimit(this.#remaining));
    if (maxCostUsd <= 0) return undefined;
    this.#remaining -= usdUnits(maxCostUsd);
    let charged = maxCostUsd;
    return {
      maxCostUsd,
      record: (cost: Readonly<ScanCost> | null | undefined) => {
        if (cost && cost.estimatedUsd > charged) {
          this.#remaining -= usdUnits(cost.estimatedUsd) - usdUnits(charged);
          charged = cost.estimatedUsd;
        }
      },
    };
  }
}
