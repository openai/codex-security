import type { JsonObject } from "./types.js";

import { validateParsedJson } from "./contract-validation.js";
import {
  hasRequiredFindingText,
  normalizedScanRelativePath,
  portableRelativePath,
} from "./contract-values.js";

export function coverageReceiptComponents(value: string): string[] {
  try {
    return portableRelativePath(value, "coverage receipt").split("/");
  } catch (error) {
    if (error instanceof Error)
      Object.assign(error, { code: "invalid_coverage_receipt_path" });
    throw error;
  }
}

export function validateWorkerReport(report: JsonObject): void {
  for (const field of ["findings", "scope", "threatModel"] as const)
    validateParsedJson(report[field], field);
}

export function validateRetainedCoverage(coverage: JsonObject): void {
  for (const field of [
    "surfaces",
    "explicitExclusions",
    "deferred",
    "resolvedDeferred",
    "openQuestions",
  ] as const)
    validateParsedJson(coverage[field], `coverage.${field}`);
  for (const [index, row] of (coverage.deferred as JsonObject[]).entries()) {
    if (Array.isArray(row.paths))
      for (const value of row.paths as string[])
        if (
          !hasRequiredFindingText(value) ||
          !normalizedScanRelativePath(value, true)
        )
          throw new Error(
            `coverage.deferred[${index}].paths: expected a safe repository-relative POSIX path`,
          );
  }
}
