import type { DatabaseSync } from "node:sqlite";
import { stripScanText } from "./scan-text";
import {
  parseJson,
  requireFiniteNumbers,
  stringifyJson,
} from "../helpers/json";
import { isRecord } from "../record";
import { databaseEncoding, requireSqliteText } from "./database";
import { withScanCompletionLock } from "./completion-lock";
import { requireUuid } from "./scan-owner";
import { resolveScanId } from "./scan-thread";
import { transaction } from "./transaction";

function savedRecipe(database: DatabaseSync, scanId: string, running = false) {
  // Read bytes so Node 22 cannot truncate malformed SQLite text at a NUL.
  const row = database
    .prepare(
      `SELECT json_quote(parent_scan_id) AS parent_scan_id, status = 'running' AS running, typeof(recipe_json) AS kind, CAST(recipe_json AS BLOB) AS recipe
       FROM scans WHERE id = ?`,
    )
    .get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  if (running && (!row.running || row.recipe === null))
    throw new Error("Only a running CLI scan can increase its cost limit.");
  if (row.recipe === null)
    throw new Error("This scan does not have a saved launch recipe.");

  const text = row.kind === "text";
  const saved = new TextDecoder(text ? databaseEncoding(database) : "utf-8", {
    fatal: true,
    ignoreBOM: text,
  }).decode(row.recipe as Uint8Array);
  return {
    parentScanId: JSON.parse(String(row.parent_scan_id)) as string | null,
    recipe: running ? parseRecipe(saved) : publicRecipe(saved),
    scanId,
  };
}

export function leadsOnly(recipe: Record<string, unknown>) {
  return (
    Array.isArray(recipe.leadSources) &&
    recipe.leadSources.length > 0 &&
    !recipe.leadSources.includes("dependencies")
  );
}

export function parseRecipe(saved: string) {
  let recipe: unknown;
  try {
    recipe = parseJson(saved);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    // JSON.parse can quote a fragment of private registration metadata.
    throw new Error("The saved scan recipe is not valid JSON.");
  }
  if (!isRecord(recipe))
    throw new Error("The saved scan recipe must be an object.");
  return recipe;
}

export function readScanRecipe(database: DatabaseSync, scanId: string) {
  return savedRecipe(database, resolveScanId(database, scanId));
}

export function publicRecipe(saved: string) {
  const recipe = parseRecipe(saved);
  delete recipe._codexSecurityFileScopes;
  delete recipe._codexSecurityHostedScanId;
  requireFiniteNumbers(recipe);
  return recipe;
}

export async function setScanCostLimit(
  database: DatabaseSync,
  stateDirectory: string,
  payload: unknown,
) {
  if (!isRecord(payload) || typeof payload.scanId !== "string")
    throw new Error("set-scan-cost-limit requires payload.scanId.");
  const scanId = requireUuid(payload.scanId, "scan-id");
  const limit =
    typeof payload.maxCostUsd === "bigint"
      ? Number(payload.maxCostUsd)
      : payload.maxCostUsd;
  if (typeof limit !== "number" || !Number.isFinite(limit) || limit <= 0)
    throw new Error(
      "The scan cost limit must be a positive finite USD amount.",
    );
  return withScanCompletionLock(stateDirectory, scanId, () =>
    transaction(database, "BEGIN IMMEDIATE", () => {
      const { recipe } = savedRecipe(database, scanId, true);
      if (
        database
          .prepare(
            "SELECT 1 FROM scans WHERE id=? AND json_type(finalized_review_json,'$.budgetStop') IS NOT NULL",
          )
          .get(scanId)
      )
        throw new Error("This scan already stopped at its cost limit.");
      const previous = recipe.maxCostUsd;
      if (
        (typeof previous !== "number" && typeof previous !== "bigint") ||
        limit <= previous
      )
        throw new Error("The new cost limit must exceed the current limit.");
      // Older request digests can include the original pooled limit. Preserve
      // it for digest verification before an approval overwrites the limit.
      if (
        typeof recipe.scanRequestDigest === "string" &&
        recipe.scanRequestMaxCostUsd === undefined
      )
        recipe.scanRequestMaxCostUsd = previous;
      // Keep private registration fields and exact integers in the stored recipe.
      recipe.maxCostUsd =
        Number.isInteger(limit) && !Number.isSafeInteger(limit)
          ? BigInt(limit)
          : limit;
      requireFiniteNumbers(recipe);
      database
        .prepare(
          "UPDATE scans SET recipe_json = ?, updated_at = ? WHERE id = ?",
        )
        .run(stringifyJson(recipe, 0), new Date().toISOString(), scanId);
      return { scanId, maxCostUsd: limit };
    }),
  );
}

export function renameScan(
  database: DatabaseSync,
  scanId: string,
  name: string,
) {
  scanId = resolveScanId(database, scanId);
  if (!database.prepare("SELECT 1 FROM scans WHERE id = ?").get(scanId))
    throw new Error("Codex Security scan not found.");
  name = stripScanText(name);
  if (!name) throw new Error("Scan name cannot be empty.");
  requireSqliteText([name]);
  database.prepare("UPDATE scans SET name = ? WHERE id = ?").run(name, scanId);
  return { scanId, name };
}
