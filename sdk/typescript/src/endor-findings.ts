import {
  type ExternalImportTarget,
  validateEnrichedExternalEvidence,
  validateExternalEvidence,
} from "./external-import-contract.js";
import type { ExternalFindings } from "./external-findings.js";
import { asRecord } from "./record.js";
import {
  array,
  normalizeRecords,
  readScannerJson,
  record,
  relativePath,
  reportableScannerSeverity,
  requiredText,
  sarifRunRepositories,
  strings,
  directSarifLocation,
  readSarifResults,
  resolveSarifResult,
  text,
} from "./scanner-import.js";

/** @internal Repository claims retained in the adapter's original SARIF context. */
export function endorRepositoryUrls(
  sourceData: unknown,
  retainedUrlsOnly = false,
): string[] {
  const run = asRecord(sourceData)?.["runContext"];
  if (run == null) return [];
  if (retainedUrlsOnly) {
    // Historical projections can retain opaque run metadata alongside explicit URLs.
    const entries = asRecord(run)?.["versionControlProvenance"];
    if (!Array.isArray(entries)) return [];
    return entries
      .map((entry) => asRecord(entry)?.["repositoryUri"])
      .filter((url) => typeof url === "string");
  }
  return sarifRunRepositories(run, "Endor").map((ref) => ref.url);
}

function exceedsObjectCount(value: unknown, length: number): boolean {
  return (
    (typeof value === "number" || typeof value === "string") &&
    Number(value) > length
  );
}

function endorListObjects(root: Record<string, unknown>): unknown[] {
  const list = record(root["list"], "Endor list");
  const response = record(list["response"] ?? {}, "Endor list response");
  const {
    next_page_id: nextId,
    next_page_token: token,
    total_size: total,
  } = response;
  if (nextId != null && typeof nextId !== "string")
    throw new Error("Endor next_page_id must be a string.");
  if (
    text(nextId) ||
    (token != null && token !== 0 && token !== "0" && token !== "")
  )
    throw new Error(
      "The Endor list response has another page. Supply a complete export or an explicitly selected array.",
    );
  const values = array(list["objects"] ?? [], "Endor list.objects");
  const { count } = record(
    root["count_response"] ?? {},
    "Endor count response",
  );
  if (
    exceedsObjectCount(total, values.length) ||
    exceedsObjectCount(count, values.length)
  )
    throw new Error(
      "Endor list.objects contains fewer findings than the summary reports. Supply a complete export or an explicitly selected array.",
    );
  if (values.length) return values;

  // Protobuf can omit an empty repeated field. Recognize only its known
  // pagination envelope; don't mistake an unrecognized payload for no matches.
  if (
    list["objects"] == null &&
    (Object.keys(list).some((key) => key !== "response" && key !== "objects") ||
      Object.keys(response).some(
        (key) =>
          !["next_page_token", "next_page_id"].includes(key) &&
          !(key === "total_size" && (total === 0 || total === "0")),
      ))
  )
    throw new Error("Expected Endor list.objects in the finding export.");

  const { groups } = record(
    root["group_response"] ?? {},
    "Endor group response",
  );
  if (groups != null && Object.keys(record(groups, "Endor groups")).length)
    throw new Error(
      "The Endor report contains a summary without finding objects. Supply the complete finding export.",
    );
  return values;
}

/** Saved Endor Finding objects, an array, or an unmasked ListFindingsResponse. */
export function normalizeEndorFindings(
  input: unknown,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const root = Array.isArray(input) ? null : record(input, "Endor report");
  if (root?.["version"] === "2.1.0" && root["runs"] !== undefined)
    return normalizeEndorSarif(root, target);
  const values =
    root?.["list"] !== undefined
      ? endorListObjects(root)
      : Array.isArray(input)
        ? input
        : [input];
  return normalizeEndorObjects(values, target);
}

export function normalizeEndorObjects(
  values: unknown[],
  mode: ExternalImportTarget | "native-upload",
): ExternalFindings {
  const nativeUpload = mode === "native-upload";
  const target = nativeUpload ? "cloud" : mode;
  return normalizeRecords(
    values,
    (value) => {
      const finding = record(value, "Endor finding");
      const meta = record(finding["meta"], "Endor meta");
      const spec = record(finding["spec"], "Endor spec");
      requiredText(spec["project_uuid"], "Endor project_uuid");
      const bareName = text(spec["target_dependency_name"]);
      const name = bareName ?? text(spec["target_dependency_package_name"]);
      const paths = [
        ...new Set(
          strings(spec["dependency_file_paths"])
            .map(relativePath)
            .filter((p): p is string => p !== null),
        ),
      ];
      const metadata = record(
        spec["finding_metadata"] ?? {},
        "Endor finding_metadata",
      );
      const codeLocations = ["sast_data", "ai_sast_data"].flatMap((field) => {
        const data = record(metadata[field] ?? {}, `Endor ${field}`);
        const location = record(
          data["location"] ?? {},
          `Endor ${field} location`,
        );
        const path = relativePath(location["relative_path"]);
        if (path === null) return [];
        const line = location["start_line"];
        return [
          {
            path,
            line:
              typeof line === "number" && Number.isSafeInteger(line) && line > 0
                ? line
                : null,
          },
        ];
      });
      const locations = [
        ...paths
          .filter(
            (path) => !codeLocations.some((location) => location.path === path),
          )
          .map((path) => ({ path })),
        ...new Map(
          codeLocations.map((location) => [JSON.stringify(location), location]),
        ).values(),
      ];
      const vulnerability = record(
        metadata["vulnerability"] ?? {},
        "Endor vulnerability",
      );
      const advisory = text(
        record(vulnerability["meta"] ?? {}, "Vulnerability meta")["name"],
      );
      const aliases = strings(
        record(vulnerability["spec"] ?? {}, "Vulnerability spec")["aliases"],
      );
      const vulnerabilityIds = [
        ...new Set([...(advisory ? [advisory] : []), ...aliases]),
      ];
      const malware = asRecord(metadata["malware"]);
      const advisories = new Set([
        ...vulnerabilityIds,
        ...strings([asRecord(malware?.["meta"])?.["name"]]),
        ...strings(asRecord(malware?.["spec"])?.["aliases"]),
      ]);
      // A recommended version can refer to an introducing dependency; retain it in source_data.
      const packages = name
        ? (paths.length ? paths : [null]).map((path) => ({
            name,
            ecosystem:
              text(spec["ecosystem"])
                ?.replace(/^ECOSYSTEM_/u, "")
                .toLowerCase() ?? null,
            installed_version: text(spec["target_dependency_version"]),
            manifest_path: path,
            fixed_versions: [],
          }))
        : [];
      const context = record(finding["context"] ?? {}, "Endor context");
      const updated = text(meta["update_time"]);
      // Native uploads require all enrichment fields the worker will derive.
      const requiredIds = nativeUpload ? [...advisories] : vulnerabilityIds;
      const requiredPackages = nativeUpload || bareName ? packages : [];
      const optionalIds =
        advisories.size > requiredIds.length
          ? { advisory_ids: [...advisories] }
          : undefined;
      const optionalPackages =
        packages.length > requiredPackages.length ? { packages } : undefined;
      return validateEnrichedExternalEvidence(
        {
          title: requiredText(meta["name"], "Endor finding title"),
          description:
            [
              text(spec["summary"]),
              text(spec["explanation"]),
              text(spec["remediation"]),
            ]
              .filter(Boolean)
              .join("\n\n") || text(meta["description"]),
          severity: reportableScannerSeverity(
            text(spec["level"])?.replace(/^FINDING_LEVEL_/u, ""),
          ),
          branch:
            context["type"] === "CONTEXT_TYPE_REF" ? text(context["id"]) : null,
          code_revision: text(
            record(
              spec["source_code_version"] ?? {},
              "Endor source code version",
            )["sha"],
          ),
          source_updated_at:
            updated === null ? null : Math.floor(Date.parse(updated) / 1000),
          advisory_ids: requiredIds,
          packages: requiredPackages,
          locations,
          source_data: structuredClone(finding),
        },
        target,
        optionalIds &&
          optionalPackages && { ...optionalIds, ...optionalPackages },
        optionalIds,
        optionalPackages,
      );
    },
    (value) =>
      requiredText(
        record(value, "Endor finding")["uuid"],
        "Endor finding uuid",
      ),
    target,
  );
}

/** Endor's documented SARIF producer uses properties.finding-uuid, not its rule name. */
export function normalizeEndorSarif(
  input: unknown,
  target: ExternalImportTarget = "cloud",
): ExternalFindings {
  const entries = readSarifResults(input, "Endor", (driver) => {
    if (driver["name"] !== "endorctl")
      throw new Error("Expected the endorctl SARIF producer.");
  });
  return normalizeRecords(
    entries,
    ({ result: value, context }) => {
      const result = record(value, "Endor result");
      const properties = record(
        result["properties"],
        "Endor result properties",
      );
      requiredText(properties["project-uuid"], "Endor project-uuid");
      const { ruleId, rule, sourceData } = resolveSarifResult(context, result);
      const message = record(result["message"], "Endor message");
      const short = record(
        rule?.["shortDescription"] ?? {},
        "Endor shortDescription",
      );
      const full = record(
        rule?.["fullDescription"] ?? {},
        "Endor fullDescription",
      );
      const help = record(rule?.["help"] ?? {}, "Endor help");
      const hasCodeLocations = strings(properties["categories"]).some(
        (category) => category === "SAST" || category === "SECRETS",
      );
      const locations = array(
        result["locations"] ?? [],
        "Endor locations",
      ).flatMap((v) => {
        const direct = directSarifLocation(v, "Endor location");
        if (!direct) return [];
        const { physical, uri } = direct;
        if (uri === null || /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(uri)) return [];
        let path: string | null;
        try {
          path = relativePath(decodeURIComponent(uri));
        } catch {
          return [];
        }
        if (path === null) return [];
        const line = hasCodeLocations
          ? record(physical["region"] ?? {}, "Endor region")["startLine"]
          : null;
        return [
          {
            path,
            line:
              typeof line === "number" && Number.isSafeInteger(line) && line > 0
                ? line
                : null,
          },
        ];
      });
      return validateExternalEvidence(
        {
          title: text(short["text"]) ?? text(rule?.["name"]) ?? ruleId,
          url: text(properties["finding-url"]),
          description: [
            text(message["markdown"]) ?? text(message["text"]),
            text(full["text"]),
            text(help["markdown"]) ?? text(help["text"]),
          ]
            .filter(Boolean)
            .join("\n\n"),
          // Diagnostic level and CVSS are not Endor's finding severity. Keep both as source evidence.
          severity: "unknown",
          locations: [
            ...new Map(
              locations.map((location) => [JSON.stringify(location), location]),
            ).values(),
          ],
          source_data: sourceData(),
        },
        target,
      );
    },
    ({ result }) =>
      requiredText(
        record(
          record(result, "Endor result")["properties"],
          "Endor result properties",
        )["finding-uuid"],
        "Endor finding-uuid",
      ),
    target,
  );
}

export async function readEndorFindings(
  path: string,
  target: ExternalImportTarget = "cloud",
): Promise<ExternalFindings> {
  return normalizeEndorFindings(await readScannerJson(path), target);
}
