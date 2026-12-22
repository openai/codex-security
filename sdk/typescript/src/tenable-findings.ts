import { z } from "zod";
import { CodexSecurityError } from "./errors.js";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "./external-findings.js";
import {
  type ExternalImportTarget,
  validateExternalEvidence,
} from "./external-import-contract.js";
import {
  normalizeRecords,
  readScannerJson,
  repositoryFilePath,
  scannerSeverity,
  text,
} from "./scanner-import.js";
import { scannerRepositoryBinding } from "./scanner-repository-url.js";

export const tenableReportFormat = "tenable-one-code-repository/v1";

// The capture joins inventory exports on asset_id and records the operator's SCM binding.
const nonblank = z.string().regex(/\S/u);
const assetId = z.guid().toLowerCase();
const selection = z.object({
  format: z.literal(tenableReportFormat),
  asset: z.object({
    asset_class: z.literal("CODE_REPOSITORY"),
    asset_id: assetId,
    asset_name: nonblank,
  }),
  repository_url: nonblank,
  findings: z.array(
    z.object({
      asset_id: assetId,
      finding_id: nonblank,
      finding_name: nonblank,
      severity: nonblank,
      state: nonblank,
      description: z.string().optional(),
      solution: z.string().optional(),
      code_file_path: nonblank.optional(),
      code_line_number: z
        .union([z.int().positive(), z.string().regex(/^\d+$/u)])
        .optional(),
    }),
  ),
});

// Older normalized imports can omit display fields and use local asset IDs.
// Validate the retained records in place so vendor extensions and ID spelling survive.
const retainedAsset = selection.shape.asset
  .partial({ asset_name: true })
  .extend({ asset_id: nonblank });
const retainedFinding = selection.shape.findings.element
  .partial({ finding_name: true, severity: true, state: true })
  .extend({ asset_id: nonblank });

function findingLocations(rawPath?: string, rawLine?: number | string) {
  if (rawPath === undefined && rawLine === undefined) return [];
  const path = repositoryFilePath(rawPath);
  if (!path)
    throw new Error(
      "Tenable code locations require a repository-relative file path.",
    );
  const line = rawLine === undefined ? null : Number(rawLine);
  if (line !== null && (!Number.isSafeInteger(line) || line < 1))
    throw new Error("Tenable code line number must be a positive integer.");
  return [{ path, line }];
}

/** Stored findings may have only their retained native rows, without a report header. */
export function tenableSourceRepository(
  target: ExternalImportTarget,
  input: Pick<ExternalFindings, "findings" | "report">,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
): ExternalSourceRepository {
  const header =
    input.report ??
    (target === "cloud" ? input.findings[0]?.evidence.source_data : undefined);
  const asset = header?.["asset"];
  if (
    header?.["format"] !== tenableReportFormat ||
    !retainedAsset.validate(asset) ||
    (target === "cloud" && !assetId.validate(asset.asset_id))
  )
    throw new CodexSecurityError(
      "Tenable imports require a report for one code repository asset.",
    );
  const { source, check } = scannerRepositoryBinding(
    declared ?? (target === "cloud" ? references[0]?.url : undefined),
    "Tenable",
    target,
    references,
  );
  if (input.report) check(input.report["repositoryUrl"]);
  for (const { source_finding_id, evidence } of input.findings) {
    // Cloud publication already validated each normalized finding.
    if (target === "local") validateExternalEvidence(evidence, target);
    const claim = evidence.details?.repository?.url;
    if (claim !== undefined) check(claim);
    const data = evidence.source_data;
    const rowAsset = data?.["asset"];
    const finding = data?.["finding"];
    if (!retainedAsset.validate(rowAsset) || !retainedFinding.validate(finding))
      throw new CodexSecurityError(
        "Tenable evidence contains invalid native finding or asset fields.",
      );
    findingLocations(finding.code_file_path, finding.code_line_number);
    if (
      data?.["format"] !== tenableReportFormat ||
      rowAsset.asset_id !== asset.asset_id ||
      finding.asset_id !== asset.asset_id ||
      finding.finding_id !== source_finding_id
    )
      throw new CodexSecurityError(
        "Tenable findings must retain their native finding ID and one code repository asset.",
      );
    check(data["repository_url"]);
  }
  return source;
}

export async function readTenableFindings(
  path: string,
  sourceRepositoryUrl: string,
  references: readonly ExternalSourceRepository[] = [],
  target: ExternalImportTarget = "local",
): Promise<ExternalFindings> {
  const { check } = scannerRepositoryBinding(
    sourceRepositoryUrl,
    "Tenable",
    target,
    references,
  );
  const {
    asset,
    repository_url,
    findings: rows,
  } = selection.parse(await readScannerJson(path));
  const report = {
    format: tenableReportFormat,
    repositoryUrl: check(repository_url),
    asset,
  };
  const ids = new Set<string>();
  for (const finding of rows) {
    if (finding.asset_id !== asset.asset_id)
      throw new Error(
        "Every Tenable finding must belong to the selected Code Repository asset.",
      );
    if (ids.has(finding.finding_id))
      throw new Error(`Duplicate Tenable finding ID: ${finding.finding_id}`);
    ids.add(finding.finding_id);
  }
  function evidence(finding: (typeof rows)[number]) {
    const severity = finding.severity.trim().toLowerCase();
    return validateExternalEvidence(
      {
        title: finding.finding_name,
        severity: scannerSeverity(
          severity === "info" ? "informational" : severity,
        ),
        description: text(finding.description),
        locations: findingLocations(
          finding.code_file_path,
          finding.code_line_number,
        ),
        source_data: {
          format: tenableReportFormat,
          repository_url,
          asset,
          finding,
        },
      },
      target,
    );
  }
  if (target === "cloud")
    return normalizeRecords(
      rows,
      evidence,
      (finding) => finding.finding_id,
      target,
      { report },
    );
  return {
    read: rows.length,
    report,
    findings: rows.map((finding) => ({
      source_finding_id: finding.finding_id,
      evidence: evidence(finding),
    })),
    excluded: [],
  };
}
