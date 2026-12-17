import { asRecord } from "../../sdk/typescript/src/record.ts";

/** Incomplete attempts contribute only to known subtotals, even if stale top-level counters exist. */
export function readUsage(value: unknown) {
  const sample = asRecord(value);
  const partial =
    sample?.coverage === "partial" || sample?.coverage === "unavailable";
  const known = asRecord(sample?.knownUsage);
  return {
    partial,
    counters: partial ? known : sample,
    // Older summaries also accepted a knownUsage subtotal without a coverage label.
    subtotal: partial || (sample && "knownUsage" in sample) ? known : sample,
  };
}
