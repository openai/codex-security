import { createHash, hash } from "node:crypto";
import { isAbsolute } from "node:path";
import type {
  CoverageMode,
  Finding,
  FindingLocation,
  FindingsDocument,
  ScanManifest,
} from "./models.js";
import { isWindowsUnsafePathComponent } from "./windows-path.ts";

export type ScanReview = NonNullable<ScanManifest["scan"]["review"]>;

export interface LoadedContract {
  mode: CoverageMode;
  manifest: ScanManifest;
  findings: FindingsDocument;
  review: ScanReview;
}

/** A split without every saved version leaves the old finding active as well. */
export const SPLIT_SIBLINGS =
  "To split siblings, resubmit one unchanged. Give every other one a distinct identity.instance and a provenance.previousFindings array with complete copies of all its saved versions.";

export class SealedContractError extends Error {
  readonly #rejection?: { reason: string; location?: string };
  get rejection() {
    return this.#rejection;
  }
  constructor(
    message: string,
    options?: ErrorOptions & { reason?: string; location?: string },
  ) {
    super(message, options);
    this.name = new.target.name;
    if (options?.reason)
      this.#rejection = {
        reason: options.reason,
        ...(options.location !== undefined && { location: options.location }),
      };
  }
}

export class SealedContractSchemaError extends SealedContractError {}

export const SEALED_DEFERRED_PATH_RULE = "invalidSealedDeferredPath";
export const DEFERRED_PATH_LOCATION = /^\/deferred\/(\d+)\/paths\/(\d+)$/u;

/** Match the producer's whitespace rules without changing saved text. */
export function hasRequiredFindingText(value: unknown): value is string {
  return (
    typeof value === "string" &&
    !/^[\p{White_Space}\u001c-\u001f]*$/u.test(value)
  );
}

/** @internal */
export function scanPathParts(value: string, allowDot = false) {
  if (
    !value ||
    value.startsWith("/") ||
    /^[A-Za-z]:/u.test(value) ||
    /[\\\u0000-\u001f]/u.test(value)
  )
    return;
  const parts = value.split("/").filter((part) => part && part !== ".");
  if ((allowDot || parts.length) && !parts.includes("..")) return parts;
}

/** Return canonical spelling for a valid scan-relative POSIX path. */
export function normalizedScanRelativePath(
  value: string,
  allowDot = false,
): string | undefined {
  if (!value.isWellFormed()) return;
  const parts = scanPathParts(value, allowDot);
  if (!parts) return;
  const normalized = parts.join("/") || ".";
  if (!isAbsolute(normalized)) return normalized;
}

export function safeRelativePath(
  value: string,
  context: string,
  allowDot = false,
): string {
  const normalized = normalizedScanRelativePath(value, allowDot);
  if (normalized === undefined)
    throw new SealedContractError(
      `${context}: expected a safe scan-relative POSIX path.`,
    );
  return normalized;
}

export function portableRelativePath(value: string, context: string): string {
  const normalized = safeRelativePath(value, context);
  if (
    !/[^\s\u0085]/u.test(value) ||
    value.split("/").some(isWindowsUnsafePathComponent)
  ) {
    throw new SealedContractError(
      `${context}: expected a safe scan-relative POSIX path.`,
    );
  }
  return normalized;
}

export function safeScopePath(value: string): string {
  return value === "."
    ? value
    : safeRelativePath(value, "manifest scope include path");
}

/** @internal */
export function sha256Text(value: string): string {
  return hash("sha256", value);
}

export function deriveFindingIdentity(
  scanId: string,
  targetId: string,
  ruleId: string,
  identity: Finding["identity"],
) {
  const fingerprint = `codex-security/v1:sha256:${sha256Text(
    [
      "codex-security/v1",
      targetId,
      ruleId,
      identity.anchor,
      identity.instance ?? "",
    ].join("\0"),
  )}`;
  return {
    findingId: `csf_${sha256Text(fingerprint).slice(0, 24)}`,
    occurrenceId: `occ_${sha256Text([scanId, fingerprint].join("\0")).slice(0, 24)}`,
    ruleId,
    identity,
    fingerprints: {
      algorithm: "codex-security/v1" as const,
      primary: fingerprint,
    },
  };
}

export function primaryLocation(finding: Finding): FindingLocation {
  return (
    finding.locations.find((entry) => entry.role === "root_control") ??
    finding.locations[0]!
  );
}

export function usesDeepPresentation(
  mode: string,
  findings: readonly Finding[],
) {
  return (
    mode === "deep_repository" ||
    (mode === "scoped_path" &&
      findings.some(
        (f) =>
          explicitCandidateIds(f).some(hasRequiredFindingText) ||
          hasRequiredFindingText(f.extensions?.reportId),
      ))
  );
}

export function explicitCandidateIds(finding: Finding) {
  return [finding.provenance?.["candidateId"], finding.extensions?.candidateId];
}

export function explicitCandidateId(finding: Finding): string | undefined {
  return explicitCandidateIds(finding).find(
    (value): value is string =>
      typeof value === "string" && value.trim() !== "",
  );
}

/** Stable identity of the retained import source, shared by registration and sealing. */
export function importTargetName(format: string, contents: Uint8Array) {
  const digest = createHash("sha256")
    .update(format)
    .update("\0")
    .update(contents)
    .digest("hex");
  return `${format}-${digest}`;
}
