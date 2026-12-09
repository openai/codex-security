import {
  type ExternalImportTarget,
  validateEnrichedExternalEvidence,
} from "./external-import-contract.js";
import type { ExternalFindings } from "./external-findings.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";
import { isRecord } from "./record.js";
import {
  normalizeRecords,
  record,
  requiredText,
  scannerSeverity,
  strings,
  text,
} from "./scanner-import.js";

type ArmorCodeFinding = Record<string, unknown>;

function armorCodeId(value: unknown): string {
  if (typeof value === "string")
    return requiredText(value, "ArmorCode finding ID");
  if (typeof value === "number" && Number.isSafeInteger(value))
    return String(value);
  throw new Error("ArmorCode finding ID must be text or a safe integer.");
}

function stringValues(...values: unknown[]): string[] {
  return values
    .flat()
    .flatMap((item) =>
      Number.isSafeInteger(item) ? String(item) : (text(item) ?? []),
    );
}

/** Recover the source repository independently of the finding's scan type. */
export function armorCodeRepositoryUrl(
  finding: ArmorCodeFinding | null | undefined,
  target: ExternalImportTarget,
): string | undefined {
  const repository = finding?.["repository"];
  const url =
    text(finding?.["sourceRepositoryUrl"]) ??
    text(finding?.["repositoryUrl"]) ??
    text(isRecord(repository) ? repository["url"] : repository);
  return url
    ? declaredScannerRepositoryUrl(url, "ArmorCode", target)
    : undefined;
}

/** Normalize stable finding records while retaining the original ArmorCode row. */
export function normalizeArmorCodeFindings(
  input: unknown,
  target: ExternalImportTarget = "cloud",
  sourceRepositoryUrl?: string,
): ExternalFindings {
  const { findings, issues, ...report }: ArmorCodeFinding = Array.isArray(input)
    ? { findings: input }
    : record(input, "ArmorCode report");
  let raw = findings ?? issues;
  if (isRecord(report["data"])) {
    const { findings: nested, ...metadata } = report["data"];
    raw ??= nested;
    if (Object.keys(metadata).length) report["data"] = metadata;
    else delete report["data"];
  }
  if (!Array.isArray(raw))
    throw new Error("ArmorCode report must contain a findings array.");
  const declaredUrl =
    sourceRepositoryUrl === undefined
      ? undefined
      : declaredScannerRepositoryUrl(sourceRepositoryUrl, "ArmorCode", target);
  return normalizeRecords(
    raw as ArmorCodeFinding[],
    (finding) => {
      const { url: scannerUrl, findingUrl, cve, lastUpdated } = finding;
      const url = text(scannerUrl ?? findingUrl);
      const fallback =
        typeof scannerUrl === "string" && !url ? text(findingUrl) : null;
      const { locations, location, filePath, lineNumber } = finding;
      const rawLocations = Array.isArray(locations)
        ? locations
        : [location || { path: filePath, line: lineNumber }];
      const description = text(
        finding["description"] ??
          finding["details"] ??
          finding["toolDescription"],
      );
      const mitigation = text(finding["mitigation"]);
      const isSast = strings(finding["scanType"]).some(
        (type) => type.toLowerCase() === "sast",
      );
      const ruleIds = stringValues(finding["ruleId"]);
      const weaknessIds = stringValues(finding["cwe"], finding["cwesStrings"]);
      const repositoryUrl =
        armorCodeRepositoryUrl(finding, target) ?? declaredUrl;
      if (isSast && !repositoryUrl)
        throw new Error(
          "ArmorCode SAST evidence requires its source repository. For a single-repository report, supply its verified --source-repository-url.",
        );
      const evidence = {
        title: requiredText(
          finding["title"] ?? finding["name"] ?? finding["findingName"],
          "ArmorCode finding title",
        ),
        severity: scannerSeverity(text(finding["severity"])?.toLowerCase()),
        description: isSast
          ? description
          : description && mitigation
            ? `${description}\n\nMitigation: ${mitigation}`
            : (description ?? mitigation),
        url,
        ...(Array.isArray(cve) && {
          advisory_ids: cve.filter((value) => typeof value === "string"),
        }),
        locations: rawLocations.flatMap((value) => {
          if (!isRecord(value)) return [];
          const path = text(
            value["path"] ?? value["filePath"] ?? value["file"],
          );
          if (!path) return [];
          const line =
            value["line"] ?? value["startLine"] ?? value["lineNumber"];
          const valid =
            typeof line === "number" && Number.isSafeInteger(line) && line > 0;
          return [{ path, line: valid ? line : null }];
        }),
        ...(typeof lastUpdated === "number" &&
          Number.isSafeInteger(lastUpdated) && {
            source_updated_at: Math.floor(lastUpdated / 1000),
          }),
        ...(isSast && {
          details: {
            kind: "sast",
            ...(repositoryUrl && { repository: { url: repositoryUrl } }),
            source_status: text(
              finding["status"] ?? finding["toolFindingStatus"],
            ),
            scanner_origin: text(finding["source"]),
            scanner_verdict: text(finding["toolStatusOriginal"]),
            ...(ruleIds.length > 0 && { rule: { id: ruleIds.join(", ") } }),
            ...(weaknessIds.length > 0 && {
              weakness_ids: [...new Set(weaknessIds)],
            }),
            ...(mitigation && { remediation_instructions: mitigation }),
          },
        }),
        source_data: structuredClone(finding),
      } satisfies ExternalFindingEvidence;
      return validateEnrichedExternalEvidence(
        evidence,
        target,
        fallback && URL.canParse(fallback) ? { url: fallback } : undefined,
      );
    },
    (finding) =>
      armorCodeId(
        finding["source_finding_id"] ??
          finding["findingId"] ??
          finding["id"] ??
          finding["finding_id"],
      ),
    target,
    { report },
  );
}
