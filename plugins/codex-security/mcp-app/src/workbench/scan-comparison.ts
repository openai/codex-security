import { lstatSync } from "node:fs";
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
  ComparisonUnsupported,
  parseComparisons,
  reverseHash,
  validateComparison,
  writeComparison,
  type Comparison,
} from "./comparison-save";
import { databaseEncoding, openWorkbenchDatabase } from "./database";
import { backfillLegacyDetails } from "./legacy-findings";
import { DeferredRepositoryRepair } from "./migrations";
import { repositoryScope } from "./repository-scope";
import { transaction } from "./transaction";

export type { MatchingPlan };
export type CompareRequest = {
  beforeScanId: string;
  afterScanId: string;
  requireMatches?: boolean;
  includeMatchingInputs?: true | "if-missing" | "always";
};
export type SaveRequest = {
  beforeScanId: string;
  afterScanId: string;
  saveIfMissing?: boolean;
  expectedReverseHash?: string;
  matchesJson: string;
};

const defer = { requiresPython: true };
async function withHistory<T>(
  path: string,
  action: (db: DatabaseSync) => Promise<T>,
) {
  if (process.platform === "win32") return defer;
  let database: DatabaseSync | undefined;
  try {
    database = await openWorkbenchDatabase(path, {
      deferred: true,
      requireRepository: true,
    });
    // Admission histories have different reopening and comparison rules.
    if (
      database
        .prepare("SELECT 1 FROM sqlite_schema WHERE name='scan_admissions'")
        .get() ||
      database
        .prepare("SELECT 1 FROM scans WHERE target_id IS NULL LIMIT 1")
        .get()
    )
      return defer;
    return await action(database);
  } catch (error) {
    if (
      error instanceof DeferredRepositoryRepair ||
      error instanceof ComparisonUnsupported
    )
      return defer;
    throw error;
  } finally {
    database?.close();
  }
}

class UnavailableScan extends Error {}
async function coverage(
  scan: Scan,
  read: ReturnType<typeof comparisonReader>,
): Promise<Scope> {
  if (scan.digest === null)
    throw new UnavailableScan("Only sealed scans can be compared.");
  if (resolve(scan.dir) !== scan.dir) throw new ComparisonUnsupported();
  if (!lstatSync(scan.dir, { throwIfNoEntry: false })?.isDirectory())
    throw new UnavailableScan(
      "Scan directory must be an existing canonical non-symlink directory.",
    );
  try {
    const { contract } = await read(scan.dir, scan.id, scan.digest);
    const { includePaths, excludePaths } = contract.manifest.scan.scope;
    return {
      includePaths,
      excludePaths,
      patterns: contract.review.excludedPaths,
    };
  } catch (error) {
    if (
      error instanceof SealedContractError &&
      !(error instanceof SealedContractSchemaError) &&
      (error.message === "The sealed scan manifest changed after completion." ||
        error.message.endsWith("sealed artifact changed or is missing.") ||
        (error.cause as NodeJS.ErrnoException | undefined)?.code === "ENOENT")
    )
      throw new UnavailableScan(error.message);
    // A legacy schema or stricter file check can fail native admission.
    // Never save a result or silently skip a scan with ambiguous coverage.
    throw new ComparisonUnsupported();
  }
}

function supportsScope(scope: Scope) {
  if (scope.patterns.some((pattern) => pattern.includes("[")))
    throw new ComparisonUnsupported();
}

function comparisonState(
  db: DatabaseSync,
  request: CompareRequest,
  before: Scan,
  after: Scan,
) {
  requirePair(before, after);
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
  return {
    cached: saved
      ? (JSON.parse(String(saved.result_json)) as Comparison)
      : undefined,
    reverse,
  };
}

export async function compareScans(
  path: string,
  request: CompareRequest,
  pluginRoot?: string,
) {
  return withHistory(path, async (db) => {
    const before = selectedScan(db, request.beforeScanId);
    const after = selectedScan(db, request.afterScanId);
    requirePair(before, after);
    const { cached } = comparisonState(db, request, before, after);
    if (
      request.includeMatchingInputs &&
      (request.includeMatchingInputs !== "if-missing" || !cached)
    ) {
      // Inputs can repair details. A cached comparison never authorizes a repair
      // unless the caller explicitly asks for evidence again.
      for (const scan of [before, after]) {
        if (
          !scan.digest ||
          !(await backfillLegacyDetails(db, scan.id, { pluginRoot }))
        )
          return defer;
      }
    }
    const scope = await coverage(after, comparisonReader(pluginRoot));
    supportsScope(scope);
    return transaction(db, "BEGIN", () => {
      if (
        !isDeepStrictEqual(after, selectedScan(db, request.afterScanId)) ||
        !isDeepStrictEqual(before, selectedScan(db, request.beforeScanId))
      )
        return defer;
      const { cached, reverse } = comparisonState(db, request, before, after);
      const mode = request.includeMatchingInputs;
      const evidence = Boolean(mode && (mode !== "if-missing" || !cached));
      const previous = occurrences(db, before.id, evidence),
        current = occurrences(db, after.id, evidence);
      const result = comparisonResult(
        db,
        before,
        after,
        previous,
        current,
        cached,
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

export async function saveScanComparison(
  path: string,
  request: SaveRequest,
  pluginRoot?: string,
) {
  return withHistory(path, async (db) => {
    const { batch, comparisons } = parseComparisons(
      request.beforeScanId,
      request.matchesJson,
    );
    if (request.saveIfMissing && request.expectedReverseHash !== undefined)
      return defer;
    const after = selectedScan(db, request.afterScanId);
    if (after.status !== "complete")
      throw new Error("Only completed scans can be compared.");
    const scope = await coverage(after, comparisonReader(pluginRoot));
    if (!batch) supportsScope(scope);
    return transaction(db, "BEGIN IMMEDIATE", () => {
      if (!isDeepStrictEqual(after, selectedScan(db, request.afterScanId)))
        return defer;
      const current = occurrences(db, after.id),
        afterIds = new Set(current.keys());
      const selected = [];
      for (const [id, payload] of comparisons) {
        const before = selectedScan(db, id);
        if (batch && before.id !== id)
          throw new Error("Use full scan IDs for batched comparisons.");
        requirePair(before, after);
        const previous = occurrences(db, before.id);
        const matches = validateComparison(
          payload,
          new Set(previous.keys()),
          afterIds,
        );
        selected.push({
          before,
          previous: batch ? undefined : previous,
          matches,
        });
      }
      // Complete all compatibility decisions before writing. Every reverse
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
        current,
        matches,
        scope,
      );
    });
  });
}

export async function listUnmatchedScanPairs(
  path: string,
  request: MatchingPlan,
  pluginRoot?: string,
) {
  if (
    process.platform !== "linux" ||
    resolve(request.repository) !== request.repository
  )
    return defer;
  return withHistory(path, async (db) => {
    const repository = resolvedPathText(request.repository, false);
    const decoder = new TextDecoder(databaseEncoding(db), {
      fatal: true,
      ignoreBOM: true,
    });
    const select = () => {
      const scope = repositoryScope(db, request.repository, decoder);
      // Matching uses the selected component directly. History browsing may
      // instead return its enclosing checkout when the component has no rows.
      if (!scope || scope.path !== request.repository)
        throw new ComparisonUnsupported();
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
    const read = comparisonReader(pluginRoot);
    const available = new Set<string>();
    for (const scan of selected) {
      try {
        await coverage(scan, read);
        available.add(scan.id);
      } catch (error) {
        if (!(error instanceof UnavailableScan)) throw error;
      }
    }
    return transaction(db, "BEGIN", () => {
      if (!isDeepStrictEqual(selected, select())) return defer;
      return matchingPlan(db, request, repository, selected, available);
    });
  });
}
