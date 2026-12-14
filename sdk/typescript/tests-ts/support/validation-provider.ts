import { spyOn } from "bun:test";
import { ContinuumValidationProvider } from "../../src/continuum-validation-provider.js";
import { TenzaiValidationProvider } from "../../src/tenzai-validation-provider.js";
import { creation } from "./continuum-validation-fixtures.js";
import type {
  ValidationItemRecord,
  ValidationProviderAssessment,
} from "../../src/validation-provider.js";

export const testId = "00000000-0000-4000-8000-000000000001";
export const tenzai = {
  application_id: "30000000-0000-4000-8000-000000000001",
  target_url: "https://example.test/",
};

export function assessment(
  itemId: string,
  fields: Partial<ValidationItemRecord>,
) {
  const provider = fields.provider ?? "continuum";
  return {
    record: {
      itemId,
      provider,
      severityBefore: "high",
      severityAfter: "high",
      verdict: fields.unavailable ? "UNAVAILABLE" : "EXPLOITABLE",
      reasons: [],
      claimMatch: "unknown",
      freshness: { stale: false, reasons: [] },
      ...fields,
    },
    report: "Report for " + itemId,
    unavailable: fields.unavailable,
    disposition:
      fields.disposition ??
      (fields.unavailable || fields.terminalStatus ? "deferred" : "reportable"),
    provenance: { provider, providerVersion: "1" },
  } satisfies ValidationProviderAssessment;
}

export function declinedValidation(itemId: string) {
  return assessment(itemId, {
    ...creation("f", "synthetic"),
    submittedAt: "2026-01-01T00:00:00Z",
    verdict: "DISCARDED",
    disposition: "not_applicable",
    statusMessage: "Synthetic provider declined validation",
  });
}

const dispositions = {
  CONFIRMED: "reportable",
  REFUTED: "suppressed",
  NOT_EXPLOITED: "not_applicable",
  UNAVAILABLE: "deferred",
} as const;
export type RuntimeVerdict = keyof typeof dispositions;

export function runtimeAssessment(
  itemId: string,
  verdict: RuntimeVerdict = "CONFIRMED",
) {
  return assessment(itemId, {
    provider: "tenzai",
    verdict,
    disposition: dispositions[verdict],
    terminalStatus: "SUCCESS",
    findingId: testId,
    submittedAt: "2026-01-01T00:00:00Z",
    freshness: {
      stale: false,
      validatedAt: "2026-01-02T00:00:00Z",
      reasons: [],
    },
  });
}

export const mockContinuum = (...items: ValidationProviderAssessment[]) =>
  spyOn(
    ContinuumValidationProvider.prototype,
    "validateBatch",
  ).mockResolvedValue(items);
export const mockTenzai = (...items: ValidationProviderAssessment[]) =>
  spyOn(TenzaiValidationProvider.prototype, "validateBatch").mockResolvedValue(
    items,
  );
