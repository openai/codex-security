import {
  hasRequiredFindingText,
  normalizedScanRelativePath,
} from "./contract-values.js";
import { validateParsedJson } from "./validate-json.js";
import type { JsonObject } from "./types.js";
import { isWindowsUnsafePathComponent } from "./windows-path.js";

function coveragePath(value: string, label: string, allowDot: boolean) {
  const path = normalizedScanRelativePath(value, allowDot);
  if (!path || !hasRequiredFindingText(value))
    throw new Error(`${label}: expected a safe repository-relative POSIX path`);
  return path;
}

export function coverageReceiptComponents(value: string): string[] {
  const label = "coverage receipt";
  try {
    validateParsedJson(value, label, "publication");
    const parts = coveragePath(value, label, false).split("/");
    if (parts.some(isWindowsUnsafePathComponent))
      throw new Error(`${label}: expected a safe scan-relative POSIX path`);
    return parts;
  } catch (error) {
    if (error instanceof Error)
      Object.assign(error, { code: "invalid_coverage_receipt_path" });
    throw error;
  }
}

export function validateWorkerReport(report: JsonObject): void {
  for (const field of ["findings", "scope", "threatModel"] as const)
    validateParsedJson(report[field], field, "publication");
}

export function validateRetainedCoverage(coverage: JsonObject): void {
  for (const field of [
    "surfaces",
    "explicitExclusions",
    "deferred",
    "resolvedDeferred",
    "openQuestions",
  ] as const)
    validateParsedJson(coverage[field], `coverage.${field}`, "publication");
  for (const [index, row] of (coverage.deferred as JsonObject[]).entries()) {
    if (Array.isArray(row.paths))
      for (const value of row.paths as string[])
        coveragePath(value, `coverage.deferred[${index}].paths`, true);
  }
}
