import * as z from "zod/v4";
import { resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import {
  SealedContractError,
  SealedContractSchemaError,
} from "../contract-values";
import { resolvedPathText } from "../helpers/helper-files";
import { comparisonReader } from "../sealed-contract";
import {
  matchingInput,
  occurrences,
  requirePair,
  repositoryMatcher,
  scanOrder,
  scans,
  selectedScan,
  type Scan,
} from "./comparison-history";
import {
  matchingInputs,
  matchingPlan,
  type MatchingPlan,
} from "./comparison-plan";
import { comparisonResult, type Scope } from "./comparison-result";
import {
  parseComparisons,
  reverseHash,
  validateComparison,
  writeComparison,
} from "./comparison-save";
import {
  databaseDecoder,
  type DatabaseOptions,
  historyLookup,
  withWorkbenchDatabase,
  requireSupportedHistory,
} from "./database";
import { backfillLegacyDetails } from "./legacy-findings";
import { repositoryScope } from "./repository-scope";
import { iterateRows } from "./sqlite-rows";
import { transaction } from "./transaction";

export type { MatchingPlan };
export type CompareRequest = {
  beforeScanId: string;
  afterScanId: string;
  requireMatches?: boolean;
  includeMatchingInputs?: true | "if-missing" | "always";
};
export const saveComparisonRequest = z.strictObject({
  beforeScanId: z.string(),
  afterScanId: z.string(),
  matchesJson: z.string(),
  saveIfMissing: z.boolean().optional(),
  expectedReverseHash: z.string().optional(),
});

async function withHistory<T>(
  path: string,
  options: DatabaseOptions,
  action: (db: DatabaseSync) => Promise<T>,
) {
  return withWorkbenchDatabase(path, options, (db) => {
    requireSupportedHistory(db);
    return action(db);
  });
}

function verifySnapshot(previous: Scan | Scan[], current: Scan | Scan[]) {
  if (!isDeepStrictEqual(previous, current))
    throw new Error(
      "Scan history changed during comparison. Retry the command.",
    );
}

async function ensureDetails(db: DatabaseSync, id: string) {
  if (!(await backfillLegacyDetails(db, id)))
    throw new Error("Could not restore the sealed findings for comparison.");
}

async function coverage(
  scan: Scan,
  read: ReturnType<typeof comparisonReader>,
): Promise<Scope> {
  if (scan.digest === null)
    throw new SealedContractError("Only sealed scans can be compared.");
  if (resolve(scan.dir) !== scan.dir)
    throw new SealedContractError(
      "Expected a canonical absolute scan directory.",
    );
  const { contract, coverage } = await read(scan.dir, scan.id, scan.digest);
  const { includePaths, excludePaths } = contract.manifest.scan.scope;
  return {
    includePaths,
    excludePaths,
    patterns: contract.review.excludedPaths,
    sealed: {
      scan: contract.manifest.scan,
      mode: contract.mode,
      coverage,
    },
  };
}

function comparisonState(
  db: DatabaseSync,
  request: CompareRequest,
  before: Scan,
  after: Scan,
) {
  const saved = db
    .prepare(
      "SELECT result_json FROM scan_comparisons WHERE before_scan_id=? AND after_scan_id=?",
    )
    .get(before.id, after.id);
  const reverse =
    !saved && (request.requireMatches || request.includeMatchingInputs)
      ? reverseHash(db, before.id, after.id)
      : undefined;
  if (!saved && request.requireMatches)
    throw new Error(
      reverse
        ? `These scans are in the wrong order. Run 'codex-security scans compare ${after.id} ${before.id}'.`
        : "No saved matches for these scans. Run 'codex-security scans compare BEFORE AFTER' first.",
    );
  return { cached: saved, reverse };
}

export async function compareScans(path: string, request: CompareRequest) {
  return withHistory(path, historyLookup, async (db) => {
    const before = selectedScan(db, request.beforeScanId);
    const after = selectedScan(db, request.afterScanId);
    requirePair(before, after, repositoryMatcher(db));
    const mode = request.includeMatchingInputs;
    const cached =
      request.requireMatches || mode === "if-missing"
        ? comparisonState(db, request, before, after).cached
        : undefined;
    if (mode && (mode !== "if-missing" || !cached)) {
      // Inputs can repair details. A cached comparison never authorizes a repair
      // unless the caller explicitly asks for evidence again.
      for (const scan of [before, after]) {
        if (!scan.digest) throw new Error("Only sealed scans can be compared.");
        await ensureDetails(db, scan.id);
      }
    }
    const scope = await coverage(after, comparisonReader());
    return transaction(db, "BEGIN", () => {
      verifySnapshot(after, selectedScan(db, request.afterScanId));
      verifySnapshot(before, selectedScan(db, request.beforeScanId));
      const { cached, reverse } = comparisonState(db, request, before, after);
      const evidence = Boolean(mode && (mode !== "if-missing" || !cached));
      const previous = occurrences(db, before.id, evidence),
        current = occurrences(db, after.id, evidence);
      const result = comparisonResult(
        db,
        before,
        after,
        previous,
        current,
        cached
          ? validateComparison(
              JSON.parse(String(cached.result_json)),
              previous,
              current,
            )
          : undefined,
        scope,
      );
      if (!mode) return result;
      return {
        ...result,
        matchingCached: Boolean(cached),
        ...(cached
          ? {}
          : reverse
            ? { expectedReverseHash: reverse }
            : { saveIfMissing: true }),
        ...(evidence
          ? {
              matchingInputs: matchingInputs(
                db,
                before,
                after,
                [...previous.values()].map(matchingInput),
                [...current.values()].map(matchingInput),
              ),
            }
          : {}),
      };
    });
  });
}

function occurrenceIds(db: DatabaseSync, scanId: string) {
  const decode = databaseDecoder(db);
  const ids = new Set<string>();
  const rows = db.prepare(
    `SELECT CASE WHEN typeof(id)='text' THEN CAST(id AS BLOB) END AS id
     FROM finding_occurrences WHERE scan_id=?`,
  );
  for (const row of iterateRows(rows, [scanId])) {
    if (row.id === null) throw new Error("Invalid finding occurrence ID.");
    ids.add(decode.decode(row.id as Uint8Array));
  }
  return ids;
}

export async function saveScanComparison(
  path: string,
  request: z.infer<typeof saveComparisonRequest>,
) {
  return withHistory(path, { deferred: true }, async (db) => {
    const { batch, comparisons } = parseComparisons(
      request.beforeScanId,
      request.matchesJson,
    );
    if (request.saveIfMissing && request.expectedReverseHash !== undefined)
      throw new Error(
        "saveIfMissing and expectedReverseHash cannot be combined.",
      );
    const after = selectedScan(db, request.afterScanId);
    if (after.status !== "complete")
      throw new Error("Only completed scans can be compared.");
    const scope = await coverage(after, comparisonReader());
    return transaction(db, "BEGIN IMMEDIATE", () => {
      verifySnapshot(after, selectedScan(db, request.afterScanId));
      // Only a single-pair response needs titles, triage and sorted locations.
      const current = batch ? undefined : occurrences(db, after.id);
      const afterIds = current ?? occurrenceIds(db, after.id);
      const selected = [];
      const sameRepository = repositoryMatcher(db);
      for (const [id, payload] of comparisons) {
        const before = selectedScan(db, id);
        if (batch && before.id !== id)
          throw new Error("Use full scan IDs for batched comparisons.");
        requirePair(before, after, sameRepository);
        const previous = batch ? undefined : occurrences(db, before.id);
        const matches = validateComparison(
          payload,
          previous ?? occurrenceIds(db, before.id),
          afterIds,
        );
        selected.push({ before, previous, matches });
      }
      // Validate the entire batch before writing. Every reverse
      // guard and the single-pair response share the same write transaction.
      const timestamp = new Date().toISOString();
      for (const { before, matches } of selected)
        writeComparison(db, before.id, after.id, matches, timestamp, request);
      if (batch) return { saved: selected.length };
      const { before, previous, matches } = selected[0];
      return comparisonResult(
        db,
        before,
        after,
        previous!,
        current!,
        matches,
        scope,
      );
    });
  });
}

export async function listUnmatchedScanPairs(
  path: string,
  request: MatchingPlan,
) {
  if (resolve(request.repository) !== request.repository)
    throw new Error("Expected a canonical absolute repository path.");
  return withHistory(path, historyLookup, async (db) => {
    const repository = resolvedPathText(request.repository, false);
    const decoder = databaseDecoder(db);
    const select = () => {
      const scope = repositoryScope(db, request.repository, decoder);
      // Matching uses the selected component directly. History browsing may
      // instead return its enclosing checkout when the component has no rows.
      if (!scope)
        throw new Error(
          "The saved scan no longer matches the selected repository checkout.",
        );
      if (scope.path !== request.repository) return [];
      return scans(
        db,
        "status='complete' AND (" + scope.clause + ")",
        scope.values,
      ).sort((a, b) => scanOrder(a, b, request.afterScanId !== undefined));
    };
    const selected = transaction(db, "BEGIN", select);
    if (
      request.afterScanId !== undefined &&
      !selected.some((scan) => scan.id === request.afterScanId)
    )
      throw new Error(
        "The scan to match is not a completed scan in this repository.",
      );
    const read = comparisonReader();
    const available = new Set<string>();
    for (const scan of selected) {
      try {
        await coverage(scan, read);
        available.add(scan.id);
      } catch (error) {
        // A damaged scan is unavailable. A broken validator affects every scan.
        if (
          !(error instanceof SealedContractError) ||
          error instanceof SealedContractSchemaError
        )
          throw error;
      }
    }
    const plan = () =>
      transaction(db, "BEGIN", () => {
        verifySnapshot(selected, select());
        return matchingPlan(db, request, repository, selected, available);
      });
    const result = plan();
    if (!result.requiresDetails) return result;
    // Only uncached pairs may repair historical details. Read the requested
    // seals outside the snapshot and verify the selected scans again.
    for (const id of result.requiresDetails) await ensureDetails(db, id);
    const repaired = plan();
    if (repaired.requiresDetails)
      throw new Error("Missing finding details after repair.");
    return repaired;
  });
}
