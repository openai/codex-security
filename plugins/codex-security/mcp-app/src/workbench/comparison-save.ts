import { createHash } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { hasRequiredFindingText } from "../contract-values";
import { compareCodePoints, parseJsonNumbers } from "../helpers/json";
import { isRecord } from "../record";
import { databaseDecoder } from "./database";

export class ComparisonUnsupported extends Error {}

type Pair = {
  beforeOccurrenceId: string;
  afterOccurrenceId: string;
  reason: string;
};

export type Comparison = {
  matches: {
    beforeOccurrenceIds: string[];
    afterOccurrenceIds: string[];
    reason: string;
    confidence: "high";
  }[];
  uncertain: Pair[];
  related?: Pair[];
};

export function parseComparisons(beforeScanId: string, matchesJson: string) {
  let payload: unknown;
  try {
    // Preserve the distinction between 1 and 1.0 in extension fields.
    payload = parseJsonNumbers(matchesJson, (number, token) => {
      if (/^-?\d+$/u.test(token)) return BigInt(token);
      if (typeof number !== "number" || !Number.isFinite(number))
        throw new SyntaxError();
      return number;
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

function text(value: unknown): value is string {
  return typeof value === "string" && hasRequiredFindingText(value);
}

export function validateComparison(
  payload: unknown,
  beforeIds: Set<string>,
  afterIds: Set<string>,
): Comparison {
  if (
    !isRecord(payload) ||
    !Array.isArray(payload.matches) ||
    !Array.isArray(payload.uncertain) ||
    ("related" in payload && !Array.isArray(payload.related)) ||
    Object.keys(payload).some(
      (key) => !["matches", "uncertain", "related"].includes(key),
    )
  )
    throw new Error(
      "Scan comparison matches must contain matches and uncertain arrays.",
    );
  const before = new Map<string, number>();
  const after = new Map<string, number>();
  function consume(
    ids: unknown,
    allowed: Set<string>,
    used: Map<string, number>,
    group: number,
  ) {
    const error =
      "Scan comparison matches must identify distinct scan findings.";
    if (!Array.isArray(ids) || !ids.length) throw new Error(error);
    for (const id of ids) {
      if (!allowed.has(id) || used.has(id)) throw new Error(error);
      used.set(id, group);
    }
  }
  for (const [group, match] of payload.matches.entries()) {
    if (!isRecord(match) || match.confidence !== "high" || !text(match.reason))
      throw new Error(
        "Scan comparison matches must have high confidence and a reason.",
      );
    if (!match.reason.isWellFormed()) throw new ComparisonUnsupported();
    consume(match.beforeOccurrenceIds, beforeIds, before, group);
    consume(match.afterOccurrenceIds, afterIds, after, group);
  }
  const seen = new Set<string>();
  for (const key of ["uncertain", "related"] as const) {
    const error =
      key === "uncertain"
        ? "Uncertain scan comparison matches must identify distinct findings."
        : "Related scan comparison findings must identify distinct findings.";
    for (const pair of (payload[key] ?? []) as unknown[]) {
      if (
        !isRecord(pair) ||
        Object.keys(pair).length !== 3 ||
        !text(pair.reason) ||
        !text(pair.beforeOccurrenceId) ||
        !text(pair.afterOccurrenceId)
      )
        throw new Error(error);
      const { beforeOccurrenceId: a, afterOccurrenceId: b } = pair;
      const identity = JSON.stringify([a, b]);
      const conflict =
        key === "uncertain"
          ? before.has(a) || after.has(b)
          : before.has(a) && before.get(a) === after.get(b);
      if (
        !beforeIds.has(a) ||
        !afterIds.has(b) ||
        conflict ||
        seen.has(identity)
      )
        throw new Error(error);
      seen.add(identity);
    }
  }
  return payload as Comparison;
}

// Reverse guards hash these exact bytes. Keep historical spaces, Unicode
// code point order, decimal spellings and escaped UTF-16 units.
function sortedJson(value: unknown): string {
  if (typeof value === "bigint") return String(value);
  if (typeof value === "number") {
    if (Object.is(value, -0)) return "-0.0";
    if (value && (Math.abs(value) < 1e-4 || Math.abs(value) >= 1e16))
      return value.toExponential().replace(/e-(\d)$/u, "e-0$1");
    return Number.isInteger(value) ? String(value) + ".0" : String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(sortedJson).join(", ") + "]";
  if (isRecord(value))
    return (
      "{" +
      Object.keys(value)
        .sort(compareCodePoints)
        .map((key) => sortedJson(key) + ": " + sortedJson(value[key]))
        .join(", ") +
      "}"
    );
  return JSON.stringify(value).replace(
    /[\u007f-\uffff]/g,
    (char) => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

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
  return createHash("sha256").update(json).digest("hex");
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
    .run(beforeId, afterId, sortedJson(payload), timestamp, timestamp);
  const insert = database.prepare(`INSERT INTO scan_comparison_matches
    (before_scan_id,after_scan_id,before_occurrence_id,after_occurrence_id,reason) VALUES (?,?,?,?,?)`);
  for (const match of payload.matches)
    for (const previous of match.beforeOccurrenceIds)
      for (const current of match.afterOccurrenceIds)
        insert.run(beforeId, afterId, previous, current, match.reason);
}
