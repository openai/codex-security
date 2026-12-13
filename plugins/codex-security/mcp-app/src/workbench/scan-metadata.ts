import type { DatabaseSync } from "node:sqlite";
import { stripScanText } from "./scan-text";
import { parseJson, requireFiniteNumbers } from "../helpers/json";
import { isRecord } from "../record";
import { databaseEncoding, requireSqliteText } from "./database";
import { resolveScanId } from "./scan-thread";

export function readScanRecipe(database: DatabaseSync, scanId: string) {
  scanId = resolveScanId(database, scanId);
  // Read bytes so Node 22 cannot truncate malformed SQLite text at a NUL.
  const row = database
    .prepare(
      `SELECT parent_scan_id, typeof(recipe_json) AS kind, CAST(recipe_json AS BLOB) AS recipe
       FROM scans WHERE id = ?`,
    )
    .get(scanId);
  if (!row) throw new Error("Codex Security scan not found.");
  if (row.recipe === null)
    throw new Error("This scan does not have a saved launch recipe.");

  const text = row.kind === "text";
  const saved = new TextDecoder(text ? databaseEncoding(database) : "utf-8", {
    fatal: true,
    ignoreBOM: text,
  }).decode(row.recipe as Uint8Array);
  return {
    parentScanId: row.parent_scan_id,
    recipe: publicRecipe(saved),
    scanId,
  };
}

export function publicRecipe(saved: string) {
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
  delete recipe._codexSecurityFileScopes;
  delete recipe._codexSecurityHostedScanId;
  requireFiniteNumbers(recipe);
  return recipe;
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
