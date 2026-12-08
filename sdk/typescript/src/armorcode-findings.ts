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

function stringValues(value: unknown): string[] {
  const values = Array.isArray(value) ? value : [value];
  return values.flatMap((item) => {
    if (typeof item === "string" && item.trim()) return [item];
    if (typeof item === "number" && Number.isSafeInteger(item))
      return [String(item)];
    return [];
  });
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
      const scannerUrl = finding["url"];
      const url = text(scannerUrl ?? finding["findingUrl"]);
      const fallback =
        typeof scannerUrl === "string" && !url
          ? text(finding["findingUrl"])
          : null;
      const locations = Array.isArray(finding["locations"])
        ? finding["locations"]
        : finding["location"]
          ? [finding["location"]]
          : [{ path: finding["filePath"], line: finding["lineNumber"] }];
      const description = text(
        finding["description"] ??
          finding["details"] ??
          finding["toolDescription"],
      );
      const mitigation = text(finding["mitigation"]);
      const lastUpdated = finding["lastUpdated"];
      const isSast = strings(finding["scanType"]).some(
        (type) => type.toLowerCase() === "sast",
      );
      const ruleIds = stringValues(finding["ruleId"]);
      const weaknessIds = [
        ...stringValues(finding["cwe"]),
        ...stringValues(finding["cwesStrings"]),
      ];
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
        ...(Array.isArray(finding["cve"]) && {
          advisory_ids: finding["cve"].filter(
            (value): value is string => typeof value === "string",
          ),
        }),
        locations: locations.flatMap((value) => {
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
