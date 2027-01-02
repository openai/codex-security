import { isDecimalField, parseContractJson } from "../contract-json";
import { asRecord, isArray, stringValues } from "../record";
import type { DatabaseSync } from "node:sqlite";
import { asciiJson } from "../helpers/json";
import { readCompletionFile } from "./completion-binding";

// Historical receipts allow a space after each colon and comma, then a newline.
function maximumLength(scanId: string, repository: string) {
  const count = Number.MAX_SAFE_INTEGER;
  return asciiJson({ scanId, repository, count }).length + 6;
}

export function scopeCount(db: DatabaseSync, id: string, dir: string) {
  const row = db
    .prepare(
      `SELECT json_array(target_path,recipe_json) AS data
    FROM scans WHERE id=? AND mode='standard' AND COALESCE(launch_kind,'scan')='scan' AND recipe_json IS NOT NULL`,
    )
    .get(id);
  if (!row) return null;
  try {
    const data: unknown = JSON.parse(String(row.data));
    if (!isArray(data) || typeof data[1] !== "string") return null;
    const recipe = asRecord(JSON.parse(data[1]));
    if (asRecord(recipe?.target)?.kind !== "paths") return null;
    const repositories = stringValues([data[0], recipe?.repository]);
    if (!repositories.length) return null;
    const max = Math.max(
      ...repositories.map((repo) => maximumLength(id, repo)),
    );
    const bytes = readCompletionFile(
      dir,
      "scoped-source-input.receipt.json",
      max,
    );
    if (!bytes) return null;
    const report = asRecord(parseContractJson(bytes));
    return report?.scanId === id &&
      typeof report.repository === "string" &&
      typeof report.count === "number" &&
      repositories.includes(report.repository) &&
      !isDecimalField(report, "count") &&
      Number.isSafeInteger(report.count) &&
      report.count >= 0
      ? report.count
      : null;
  } catch {
    // Keep the previous estimate when the receipt is unusable.
    return null;
  }
}
