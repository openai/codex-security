import { ConfigurationError } from "./errors.js";
import type { ScanCost } from "./cost.js";
import type { ScanSettings } from "./scan-settings.js";

export function batchScanBudget(
  share: number | undefined,
  settings: Pick<
    ScanSettings,
    "maxCostUsd" | "postScanPrompt" | "postScanPromptFile"
  >,
): {
  maxCostUsd?: number;
  skipFindingMatching?: true;
  ownerSuggestions?: false;
} {
  if (share === undefined) return { maxCostUsd: settings.maxCostUsd };
  if (
    settings.postScanPrompt !== undefined ||
    settings.postScanPromptFile !== undefined
  )
    throw new ConfigurationError(
      "--max-total-cost cannot cover a post-scan prompt. Remove the post-scan prompt and run it separately.",
    );
  return {
    maxCostUsd: Math.min(share, settings.maxCostUsd ?? share),
    skipFindingMatching: true,
    ownerSuggestions: false,
  };
}

// Keep decimal USD exact down to Number.MIN_VALUE (5e-324).
const decimalPlaces = 324;

function units(usd: number): bigint {
  const [mantissa, exponent] = usd.toExponential().split("e");
  const digits = mantissa!.replace(".", "");
  const scale = decimalPlaces + Number(exponent) + 1 - digits.length;
  return BigInt(digits) * 10n ** BigInt(scale);
}

function usdLimit(amount: bigint): number {
  if (amount <= 0n) return 0;
  const usd = Number(`${amount}e-${decimalPlaces}`);
  if (units(usd) <= amount) return usd;
  // If conversion rounded up, use the previous representable positive number.
  const lower = usd * (1 - Number.EPSILON / 2);
  return lower < usd ? lower : usd - Number.MIN_VALUE;
}

/** Reserve before dispatch, including in-flight attempts. Charge observed overruns to the remaining pool. */
export class BatchCostPool {
  #remaining: bigint;
  readonly share: number;

  constructor(totalUsd: number, slots: number) {
    this.#remaining =
      Number.isFinite(totalUsd) && totalUsd > 0 ? units(totalUsd) : 0n;
    this.share =
      Number.isInteger(slots) && slots > 0
        ? usdLimit(this.#remaining / BigInt(slots))
        : 0;
    if (this.share <= 0)
      throw new ConfigurationError(
        "The total cost limit must allow a positive USD amount per scan attempt.",
      );
  }

  reserve(share = this.share) {
    const maxCostUsd = Math.min(share, usdLimit(this.#remaining));
    if (maxCostUsd <= 0)
      throw new ConfigurationError(
        "The invocation cost limit is exhausted. No further scan attempts can start.",
      );
    this.#remaining -= units(maxCostUsd);
    let charged = maxCostUsd;
    return {
      maxCostUsd,
      record: (cost: Readonly<ScanCost> | null | undefined) => {
        if (cost && cost.estimatedUsd > charged) {
          this.#remaining -= units(cost.estimatedUsd) - units(charged);
          charged = cost.estimatedUsd;
        }
      },
    };
  }
}
