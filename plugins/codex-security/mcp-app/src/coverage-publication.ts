import {
  hasRequiredFindingText,
  normalizedScanRelativePath,
} from "./contract-values.js";
import { validateParsedJson } from "./validate-json.js";
import type { CanonicalDraft } from "./artifact-scan-draft.js";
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
    validateParsedJson(value, label);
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

export function recordReceiptPath(paths: Map<string, string>, name: string) {
  const key = name.toLowerCase();
  const previous = paths.get(key);
  if (previous && previous !== name) throw new Error("duplicate artifact path");
  paths.set(key, name);
}

export function receiptChecker(root: { hasFile(name: string): boolean }) {
  const paths = new Map<string, string>();
  return (ref: unknown) => {
    if (typeof ref !== "string") throw new Error("expected a string");
    const name = coverageReceiptComponents(ref).join("/");
    if (!name.startsWith("artifacts/"))
      throw new Error("expected a file under artifacts/");
    if (!root.hasFile(name)) throw new Error("missing scan artifact");
    recordReceiptPath(paths, name);
    return name;
  };
}

export function validateWorkerReport(report: CanonicalDraft): void {
  for (const field of ["findings", "scope", "threatModel"] as const)
    validateParsedJson(report[field], field);
}

export function validateRetainedCoverage(
  coverage: CanonicalDraft["reviewState"],
): void {
  for (const field of [
    "surfaces",
    "explicitExclusions",
    "deferred",
    "resolvedDeferred",
    "openQuestions",
  ] as const)
    validateParsedJson(coverage[field], `coverage.${field}`);
  for (const [index, row] of coverage.deferred.entries()) {
    if (Array.isArray(row.paths))
      for (const value of row.paths)
        coveragePath(value, `coverage.deferred[${index}].paths`, true);
  }
}
