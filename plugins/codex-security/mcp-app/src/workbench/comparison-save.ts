import { z } from "zod";
import {
  comparisonIssue,
  comparisonSchemaFor,
  type Comparison,
} from "./comparison-schema";
import { hash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { hasRequiredFindingText } from "../contract-values";
import { parseJsonNumbers, rawJsonNumber } from "../helpers/json";
import { isRecord } from "../record";
import { databaseDecoder } from "./database";

export type { Comparison };

export function parseComparisons(beforeScanId: string, matchesJson: string) {
  let payload: unknown;
  try {
    // Extension fields can contain exact integers and decimals. Keep their
    // original tokens without imposing a separate number serialization format.
    payload = parseJsonNumbers(matchesJson, (number, token) => {
      if (typeof number === "number" && !Number.isFinite(number))
        throw new SyntaxError();
      return rawJsonNumber(token);
    });
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error("Scan comparison matches must be a valid JSON object.");
  }
  if (
    isRecord(payload) &&
    Object.keys(payload).length === 1 &&
    Object.hasOwn(payload, "comparisons")
  ) {
    if (
      !isRecord(payload.comparisons) ||
      !Object.hasOwn(payload.comparisons, beforeScanId)
    )
      throw new Error("Expected comparisons including the selected scan.");
    return {
      batch: true,
      comparisons: new Map(Object.entries(payload.comparisons)),
    };
  }
  return { batch: false, comparisons: new Map([[beforeScanId, payload]]) };
}

const text = z
  .string()
  .refine((value) => hasRequiredFindingText(value) && value.isWellFormed());
const stored = comparisonSchemaFor(text, text);
// Saved matches allow extensions and report missing confidence or reason before bad IDs.
const { confidence, reason, ...ids } = stored.shape.matches.element.shape;
const savedComparison = stored.extend({
  matches: z.array(z.looseObject({ confidence, reason, ...ids })),
});
const errors = {
  matches: "Scan comparison matches must identify distinct scan findings.",
  uncertain:
    "Uncertain scan comparison matches must identify distinct findings.",
  related: "Related scan comparison findings must identify distinct findings.",
};

export function validateComparison(
  payload: unknown,
  before: ReadonlyMap<string, unknown>,
  after: ReadonlyMap<string, unknown>,
): Comparison {
  const parsed = savedComparison.safeParse(payload);
  if (!parsed.success) {
    const { issues } = parsed.error;
    if (issues.some(({ path }) => path.length < 2))
      throw new Error(
        "Scan comparison matches must contain matches and uncertain arrays.",
      );
    const [kind, , field] = issues[0]!.path;
    if (kind === "uncertain" || kind === "related")
      throw new Error(errors[kind]);
    if (field !== undefined && Object.hasOwn(ids, field))
      throw new Error(errors.matches);
    throw new Error(
      "Scan comparison matches must have high confidence and a reason.",
    );
  }
  const issue = comparisonIssue({ before, after }, parsed.data);
  if (issue) throw new Error(errors[issue.kind]);
  // Preserve original key order and extension values when serializing the row.
  return payload as Comparison;
}

// Hash the stored text verbatim, including comparisons saved by older versions.
export function reverseHash(
  database: DatabaseSync,
  beforeId: string,
  afterId: string,
) {
  const row = database
    .prepare(
      "SELECT CAST(result_json AS BLOB) AS result FROM scan_comparisons WHERE before_scan_id=? AND after_scan_id=?",
    )
    .get(afterId, beforeId);
  if (!row) return;
  const json = databaseDecoder(database).decode(row.result as Uint8Array);
  return hash("sha256", json);
}

export function writeComparison(
  database: DatabaseSync,
  beforeId: string,
  afterId: string,
  payload: Comparison,
  timestamp: string,
  guard: { saveIfMissing?: boolean; expectedReverseHash?: string },
) {
  const pair =
    "FROM scan_comparisons WHERE (before_scan_id=? AND after_scan_id=?) OR (before_scan_id=? AND after_scan_id=?)";
  const ids = [beforeId, afterId, afterId, beforeId];
  if (guard.saveIfMissing) {
    if (database.prepare("SELECT 1 " + pair).get(...ids))
      throw new Error(
        "A comparison was already saved. Rerun matching to refresh the plan.",
      );
  } else {
    if (
      guard.expectedReverseHash !== undefined &&
      guard.expectedReverseHash !== reverseHash(database, beforeId, afterId)
    )
      throw new Error(
        "The saved comparison changed. Rerun matching to refresh the plan.",
      );
    database.prepare("DELETE " + pair).run(...ids);
  }
  database
    .prepare(
      `INSERT INTO scan_comparisons (before_scan_id,after_scan_id,result_json,created_at,updated_at)
    VALUES (?,?,?,?,?)`,
    )
    .run(beforeId, afterId, JSON.stringify(payload), timestamp, timestamp);
  const insert = database.prepare(`INSERT INTO scan_comparison_matches
    (before_scan_id,after_scan_id,before_occurrence_id,after_occurrence_id,reason) VALUES (?,?,?,?,?)`);
  for (const match of payload.matches)
    for (const previous of match.beforeOccurrenceIds)
      for (const current of match.afterOccurrenceIds)
        insert.run(beforeId, afterId, previous, current, match.reason);
}
