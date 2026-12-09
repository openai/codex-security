interface Scan {
  scanId: string;
  costsUsd: (number | null)[];
}

interface Hour {
  hourId: string;
  baseline: Scan[];
  candidate: Scan[];
}

function recordId(seen: Set<string>, id: string) {
  if (typeof id !== "string" || !id || id !== id.trim() || seen.has(id)) {
    throw new Error(
      "Expected a distinct, nonempty ID without surrounding whitespace",
    );
  }
  seen.add(id);
}

function summarize(scans: Scan[], hours: number) {
  const ids = new Set<string>();
  let knownUsd = 0;
  let missingCosts = 0;
  let attempts = 0;
  for (const { scanId, costsUsd } of scans) {
    recordId(ids, scanId);
    if (!costsUsd.length) throw new Error("Missing attempt costs");
    for (const cost of costsUsd) {
      attempts++;
      if (cost === null) missingCosts++;
      else if (!Number.isFinite(cost) || cost < 0) {
        throw new Error("Expected a nonnegative cost or null");
      } else knownUsd += cost;
    }
  }
  return {
    starts: scans.length,
    attempts,
    startsPerHour: scans.length / hours,
    knownUsd,
    missingCosts,
    usdPerStart: missingCosts || !scans.length ? null : knownUsd / scans.length,
    usdPerHour: missingCosts ? null : knownUsd / hours,
  };
}

/**
 * Supply every matched hour, including [] for an observed idle arm.
 * Charge each scan and all its retries to the hour of its first start.
 * Use null for each missing charge, including failures. If either schedule
 * has gaps in start records, recover those records before comparing costs.
 * Different start counts can explain a change in spend even when individual
 * scans cost less. Matching counts alone cannot establish equivalent work.
 *
 * @example
 * compareHourlySpend([
 *   { hourId: "first", baseline: [{ scanId: "a", costsUsd: [2, 3] }],
 *     candidate: [{ scanId: "b", costsUsd: [4] }] },
 *   { hourId: "second", baseline: [], candidate: [] },
 * ]);
 */
export function compareHourlySpend(hours: Hour[]) {
  if (!hours.length) throw new Error("Expected matched hours");
  const ids = new Set<string>();
  let differentStartCounts = 0;
  for (const { hourId, baseline, candidate } of hours) {
    recordId(ids, hourId);
    if (baseline.length !== candidate.length) differentStartCounts++;
  }
  return {
    hours: hours.length,
    differentStartCounts,
    baseline: summarize(
      hours.flatMap((hour) => hour.baseline),
      hours.length,
    ),
    candidate: summarize(
      hours.flatMap((hour) => hour.candidate),
      hours.length,
    ),
  };
}
