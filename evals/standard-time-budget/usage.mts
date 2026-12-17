import { asRecord } from "../../sdk/typescript/src/record.ts";

/** Incomplete attempts contribute only to known subtotals, even if stale top-level counters exist. */
export function readUsage(value: unknown) {
  const sample = asRecord(value);
  const partial =
    sample?.coverage === "partial" || sample?.coverage === "unavailable";
  return { partial, counters: partial ? asRecord(sample.knownUsage) : sample };
}
