import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { parseTokenUsage } from "../../sdk/typescript/src/token-usage.ts";
import type { RunRecord, Variant } from "./experiment.mts";

type Attempt = Pick<RunRecord, "pair" | "variant" | "status" | "usage">;
interface Prices {
  usdPerMillion: {
    input: number;
    cachedInput: number;
    cacheWrite?: number;
    output: number;
  };
  chargesWithoutResultUsd?: Record<string, number>;
  chargedUsd?: Record<string, number | null>;
}

function dollars(value: number) {
  if (!Number.isFinite(value) || value < 0) {
    throw new Error("Expected a finite nonnegative USD amount");
  }
  return value;
}

function observedPrice(usage: unknown, rates: Prices["usdPerMillion"]) {
  const missing = { usd: null, incomplete: true };
  if (!usage || typeof usage !== "object") return missing;
  const sample = usage as Record<string, unknown>;
  const partial =
    sample.coverage === "partial" || sample.coverage === "unavailable";
  const raw = partial ? sample.knownUsage : sample;
  if (!raw || typeof raw !== "object") return missing;
  const counters = raw as Record<string, unknown>;
  const { input_tokens, cached_input_tokens, output_tokens } = counters;
  const missingReads = cached_input_tokens == null;
  const writeRate = rates.cacheWrite ?? rates.input;
  const needWrites = missingReads || writeRate !== rates.input;
  // Ignore unrelated counters when the write count cannot affect the price.
  const counts = parseTokenUsage(
    needWrites
      ? counters
      : { input_tokens, cached_input_tokens, output_tokens },
  );
  if (counts === null || counts === "overflow") return missing;
  const {
    input_tokens: input,
    cached_input_tokens: cached,
    cache_write_input_tokens: writes,
    output_tokens: output,
  } = counts;
  const remaining = input - cached - writes;
  // Price unclassified tokens at the cheapest rate still possible.
  const missingWrites =
    needWrites &&
    counts.cache_write_input_tokens_reported === false &&
    remaining > 0;
  let inputRate = rates.input;
  if (missingWrites) inputRate = Math.min(inputRate, writeRate);
  if (missingReads) inputRate = Math.min(inputRate, rates.cachedInput);
  return {
    usd: dollars(
      (remaining * inputRate +
        writes * writeRate +
        cached * rates.cachedInput +
        output * rates.output) /
        1_000_000,
    ),
    incomplete: partial || missingReads || missingWrites,
  };
}

function summarize(
  amounts: { usd: number | null; incomplete: boolean }[],
  missingResults: number,
  extraCharges: number[] = [],
) {
  const values = amounts.map(({ usd }) => usd);
  const known = values.filter((value) => value !== null).concat(extraCharges);
  const knownUsd = known.length
    ? dollars(known.reduce((sum, value) => sum + value, 0))
    : null;
  const missing =
    missingResults + amounts.filter(({ incomplete }) => incomplete).length;
  return { knownUsd, missing, totalUsd: missing ? null : knownUsd };
}

export function compareCosts(
  attempts: Attempt[],
  { usdPerMillion, chargedUsd = {}, chargesWithoutResultUsd = {} }: Prices,
  experiment?: { pairs: number },
) {
  if (
    experiment !== undefined &&
    (!Number.isSafeInteger(experiment?.pairs) || experiment.pairs < 1)
  ) {
    throw new Error("Experiment pairs must be a positive integer.");
  }
  const rates = {
    input: dollars(usdPerMillion.input),
    cachedInput: dollars(usdPerMillion.cachedInput),
    ...(usdPerMillion.cacheWrite === undefined
      ? {}
      : { cacheWrite: dollars(usdPerMillion.cacheWrite) }),
    output: dollars(usdPerMillion.output),
  };
  const keys = new Set<string>();
  for (const { pair, variant, status } of attempts) {
    if (
      !Number.isSafeInteger(pair) ||
      pair < 1 ||
      (experiment !== undefined && pair > experiment.pairs) ||
      (variant !== "baseline" && variant !== "time-aware") ||
      (status !== "completed" && status !== "failed")
    ) {
      throw new Error("Invalid attempt in runs.json");
    }
    const key = `pair-${pair}-${variant}`;
    if (keys.has(key)) throw new Error(`Duplicate attempt: ${key}`);
    keys.add(key);
  }
  for (const key of Object.keys(chargedUsd)) {
    if (!keys.has(key)) throw new Error(`Unmatched charge: ${key}`);
  }
  // A charge can outlive an interrupted run. Keep it in the subtotal,
  // but leave the missing result in the count of incomplete attempts.
  const extra: Record<Variant, number[]> = { baseline: [], "time-aware": [] };
  for (const [key, value] of Object.entries(chargesWithoutResultUsd)) {
    const match = /^pair-([1-9]\d*)-(baseline|time-aware)$/.exec(key);
    if (
      !experiment ||
      !match ||
      Number(match[1]) > experiment.pairs ||
      keys.has(key)
    ) {
      throw new Error(`Unmatched charge: ${key}`);
    }
    extra[match[2] as Variant].push(dollars(value));
  }
  function arm(variant: Variant) {
    const runs = attempts.filter((record) => record.variant === variant);
    // Each pair has at most one record per arm, including failed attempts.
    const missingResults =
      experiment === undefined ? null : experiment.pairs - runs.length;
    return {
      ...(missingResults === null ? {} : { missingResults }),
      attempted: runs.length,
      failed: runs.filter((record) => record.status === "failed").length,
      fixedPrice: summarize(
        runs.map((run) => observedPrice(run.usage, rates)),
        missingResults ?? 0,
      ),
      actual: summarize(
        runs.map(({ pair }) => {
          const value = chargedUsd[`pair-${pair}-${variant}`];
          return {
            usd: value == null ? null : dollars(value),
            incomplete: value == null,
          };
        }),
        missingResults ?? 0,
        extra[variant],
      ),
    };
  }
  return {
    scope: experiment ? "planned attempts" : "recorded attempts only",
    usdPerMillion: rates,
    baseline: arm("baseline"),
    "time-aware": arm("time-aware"),
  };
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  if (process.argv.length !== 4 && process.argv.length !== 5)
    throw new Error(
      "Usage: compare-costs.mts runs.json prices.json [experiment.json]",
    );
  const read = async (path: string) => JSON.parse(await readFile(path, "utf8"));
  const result = compareCosts(
    await read(process.argv[2]),
    await read(process.argv[3]),
    process.argv[4] === undefined ? undefined : await read(process.argv[4]),
  );
  console.log(JSON.stringify(result, null, 2));
}
