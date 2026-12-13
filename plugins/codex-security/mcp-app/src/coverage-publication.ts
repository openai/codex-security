import { hasRequiredFindingText, scanPathParts } from "./contract-values.js";
import { validateParsedJson } from "./validate-json.js";
import type { JsonObject } from "./types.js";

// Repository paths are not subject to portable artifact filename restrictions.
const windowsUnsafeComponent =
  /[<>:"|?*\x00-\x1f]|[ .]$|^(?:con|prn|aux|nul|con[iİı]n\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$/iu;

function repositoryPathParts(value: string, label: string, allowDot: boolean) {
  const parts = scanPathParts(value, allowDot);
  if (!parts || !hasRequiredFindingText(value))
    throw new Error(`${label}: expected a safe repository-relative POSIX path`);
  return parts;
}

export function coverageReceiptComponents(value: string): string[] {
  const label = "coverage receipt";
  try {
    validateParsedJson(value, label, "publication");
    const parts = repositoryPathParts(value, label, false);
    if (parts.some((part) => windowsUnsafeComponent.test(part)))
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
        repositoryPathParts(value, `coverage.deferred[${index}].paths`, true);
  }
}
