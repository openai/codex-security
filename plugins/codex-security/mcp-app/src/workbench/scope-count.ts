import type { DatabaseSync } from "node:sqlite";
import { canonicalRoot } from "./deep-workers";
import { openScanReadRoot } from "../scan-read-root";

// Bound this optional receipt by the largest JSON the inventory writer
// could produce, including Python's ASCII escapes, spaces and newline.
function maximumLength(scanId: string, repository: string) {
  return (
    JSON.stringify({
      scanId,
      repository,
      count: Number.MAX_SAFE_INTEGER,
    }).replace(/[\x7f-\uffff]/g, "000000").length + 6
  );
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
    const [target, json] = JSON.parse(String(row.data));
    const recipe = JSON.parse(json);
    if (recipe?.target?.kind !== "paths") return null;
    const repositories = [target, recipe.repository].filter(
      (value): value is string => typeof value === "string",
    );
    const max = Math.max(
      ...repositories.map((repo) => maximumLength(id, repo)),
    );
    canonicalRoot(dir);
    const root = openScanReadRoot(dir, true);
    try {
      const file = root.openFile("scoped-source-input.receipt.json");
      if (!file) return null;
      try {
        if (file.stat().size > BigInt(max)) return null;
        const bytes = file.read(Buffer.alloc(max + 1));
        if (bytes.length > max || file.read(Buffer.alloc(1)).length)
          return null;
        root.verify();
        const report = JSON.parse(
          new TextDecoder("utf8", { fatal: true }).decode(bytes),
          (key, item: unknown, context?: { source?: string }) =>
            key === "count" && !/^-?\d+$/u.test(context?.source ?? "")
              ? null
              : item,
        );
        return report?.scanId === id &&
          repositories.includes(report.repository) &&
          Number.isSafeInteger(report.count) &&
          report.count >= 0
          ? Number(report.count)
          : null;
      } finally {
        file.close();
      }
    } finally {
      root.close();
    }
  } catch {
    // Keep the previous estimate when the receipt is unusable.
    return null;
  }
}
