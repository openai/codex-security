import type { ExternalImportTarget } from "./external-import-contract.js";
import { validateEnrichedExternalEvidence } from "./external-import-contract.js";
import type { ExternalFindings } from "./external-findings.js";
import type { ExternalFindingEvidence } from "./external-import-models.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";
import { isRecord, wireJson } from "./record.js";
import {
  locationLine,
  normalizeRecords,
  record,
  repositoryFilePath,
  requiredText,
  scannerPrimaryUrl,
  scannerSeverity,
  strings,
  text,
} from "./scanner-import.js";

type ArmorCodeFinding = Record<string, unknown>;

const idFields = ["source_finding_id", "findingId", "id", "finding_id"];

function findingTitle(row: ArmorCodeFinding) {
  return row["title"] ?? row["name"] ?? row["findingName"];
}

export function isArmorCodeFinding(row: ArmorCodeFinding): boolean {
  return (
    "scanType" in row &&
    idFields.some((key) => key in row) &&
    text(findingTitle(row)) !== null
  );
}

function armorCodeId(row: unknown): string {
  const finding = record(row, "ArmorCode finding");
  for (const key of idFields) {
    const value = finding[key];
    if (value == null) continue;
    if (typeof value === "string")
      return requiredText(value, "ArmorCode finding ID");
    if (typeof value === "number" && Number.isSafeInteger(value))
      return String(value);
    break;
  }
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

function armorCodeFile(value: unknown) {
  return typeof value === "string" && !/[\\/]\.$/u.test(value)
    ? repositoryFilePath(value)
    : null;
}

function armorCodeLocation(value: unknown) {
  if (!isRecord(value)) return [];
  const { path, filePath, file, line, startLine, lineNumber } = value;
  const source =
    armorCodeFile(path) ?? armorCodeFile(filePath) ?? armorCodeFile(file);
  if (!source) return [];
  const number =
    locationLine(line) ?? locationLine(startLine) ?? locationLine(lineNumber);
  return [{ path: source, line: number }];
}

function armorCodeLocations(finding: ArmorCodeFinding) {
  const { locations, location, filePath, lineNumber } = finding;
  const files = Array.isArray(locations)
    ? locations.flatMap(armorCodeLocation)
    : [];
  if (files.length) return files;
  const single = armorCodeLocation(location);
  return single.length ? single : armorCodeLocation({ filePath, lineNumber });
}

/** Recover the source repository independently of the finding's scan type. */
export function armorCodeRepositoryUrls(
  finding: ArmorCodeFinding | null | undefined,
  target: ExternalImportTarget,
): string[] {
  const repository = finding?.["repository"];
  return [
    finding?.["sourceRepositoryUrl"],
    finding?.["repositoryUrl"],
    isRecord(repository) ? repository["url"] : repository,
  ].flatMap((value) => {
    const url = text(value);
    return url ? [declaredScannerRepositoryUrl(url, "ArmorCode", target)] : [];
  });
}

/** Normalize stable finding records while retaining the original ArmorCode row. */
export function normalizeArmorCodeFindings(
  input: unknown,
  target: ExternalImportTarget = "cloud",
  sourceRepositoryUrl?: string,
): ExternalFindings {
  const document = Array.isArray(input)
    ? { findings: input }
    : record(input, "ArmorCode report");
  const raw =
    document["findings"] ??
    document["issues"] ??
    (isRecord(document["data"]) ? document["data"]["findings"] : undefined);
  if (!Array.isArray(raw))
    throw new Error("ArmorCode report must contain a findings array.");
  const report = { ...document };
  delete report["findings"];
  delete report["issues"];
  if (isRecord(report["data"]) && !wireJson.isRawJSON(report["data"])) {
    const data = { ...report["data"] };
    delete data["findings"];
    if (Object.keys(data).length) report["data"] = data;
    else delete report["data"];
  }
  const declaredUrl =
    sourceRepositoryUrl === undefined
      ? undefined
      : declaredScannerRepositoryUrl(sourceRepositoryUrl, "ArmorCode", target);
  return normalizeRecords<unknown>(
    raw,
    (value) => {
      const finding = record(value, "ArmorCode finding");
      const description = text(
        finding["description"] ??
          finding["details"] ??
          finding["toolDescription"],
      );
      const mitigation = text(finding["mitigation"]);
      const lastUpdated = finding["lastUpdated"];
      const isSast =
        Array.isArray(finding["scanType"]) &&
        finding["scanType"].some(
          (value) =>
            typeof value === "string" && value.toLowerCase() === "sast",
        );
      const ruleIds = stringValues(finding["ruleId"]);
      const weaknessIds = [
        // ArmorCode repeats each CWE as a bare number and with its prefix.
        ...stringValues(finding["cwe"]).map((cwe) =>
          /^[1-9]\d*$/u.test(cwe) ? `CWE-${cwe}` : cwe,
        ),
        ...stringValues(finding["cwesStrings"]),
      ];
      const repositoryUrl =
        armorCodeRepositoryUrls(finding, target)[0] ?? declaredUrl;
      if (isSast && !repositoryUrl)
        throw new Error(
          "ArmorCode SAST evidence requires its source repository. For a single-repository report, supply its verified --source-repository-url.",
        );
      const { url, findingUrl } = finding;
      const primary = scannerPrimaryUrl(url ?? findingUrl, "ArmorCode");
      const severity = text(finding["severity"])?.toLowerCase();
      const base = {
        title: requiredText(findingTitle(finding), "ArmorCode finding title"),
        severity:
          severity === "info" ? "informational" : scannerSeverity(severity),
        description: isSast
          ? description
          : description && mitigation
            ? `${description}\n\nMitigation: ${mitigation}`
            : (description ?? mitigation),
        url: primary,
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
        source_data: finding,
      } satisfies ExternalFindingEvidence;
      const fallback =
        typeof url === "string" && !primary ? text(findingUrl) : null;
      const evidence =
        fallback && !/\p{Cc}/u.test(fallback) && URL.canParse(fallback)
          ? validateEnrichedExternalEvidence(base, target, { url: fallback })
          : base;
      const cve = finding["cve"];
      const ids = strings(Array.isArray(cve) ? cve : [cve]);
      const advisory_ids = [...new Set(ids.map((id) => id.trim()))];
      const locations = armorCodeLocations(finding);
      // Keep the other field if one exceeds the target's limits.
      return validateEnrichedExternalEvidence(
        { ...evidence },
        target,
        { locations, advisory_ids },
        { locations },
        { advisory_ids },
      );
    },
    armorCodeId,
    target,
    { report },
  );
}
