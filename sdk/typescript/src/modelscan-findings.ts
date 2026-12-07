import { stat } from "node:fs/promises";
import { join, posix } from "node:path";
import { CodexSecurityError } from "./errors.js";
import type {
  ExternalFindings,
  ExternalSourceRepository,
} from "./external-findings.js";
import {
  repositoryUrlKey,
  validateExternalEvidence,
} from "./external-import-contract.js";
import {
  array,
  normalizeRecords,
  readScannerJson,
  record,
  relativePath,
  repositoryFilePath,
  requiredText,
  scannerSeverity,
  stableId,
  text,
} from "./scanner-import.js";
import { declaredScannerRepositoryUrl } from "./scanner-repository-url.js";

export const modelscanReportFormat = "modelscan-json/v1";

type NativeRecord = Record<string, unknown>;

// ModelScan writes issue paths relative to the scanned directory, or to the
// parent directory when --path names one file.
function scanRoot(summary: NativeRecord): string {
  const input = relativePath(summary["input_path"]);
  if (input === null)
    throw new CodexSecurityError(
      "ModelScan input_path must be checkout-relative. Run modelscan from the checkout root with a relative --path.",
    );
  const path = posix.normalize(input).replace(/\/$/u, "");
  if (path === ".") return "";
  const absolute = text(summary["absolute_path"])?.replaceAll("\\", "/");
  const directory = absolute?.endsWith(`/${path}`) ? path : posix.dirname(path);
  return directory === "." ? "" : directory;
}

// An issue inside an archive, such as a PyTorch .pt file, is written as FILE:MEMBER.
function issueLocation(issue: NativeRecord, root: string) {
  const source = requiredText(issue["source"], "ModelScan issue source");
  const separator = source.indexOf(":");
  const file = separator === -1 ? source : source.slice(0, separator);
  const path = repositoryFilePath(root ? `${root}/${file}` : file);
  if (!path)
    throw new CodexSecurityError(
      "ModelScan issue source must be relative to the scanned path.",
    );
  return {
    path,
    member: separator === -1 ? null : source.slice(separator + 1) || null,
  };
}

/** Read a saved `modelscan -r json` report. */
export async function readModelScanFindings(
  path: string,
  sourceRepositoryUrl: string,
): Promise<ExternalFindings> {
  const repositoryUrl = declaredScannerRepositoryUrl(
    sourceRepositoryUrl,
    "ModelScan",
    "local",
  );
  const document = record(await readScannerJson(path), "ModelScan report");
  if (!Array.isArray(document["issues"]))
    throw new CodexSecurityError(
      "Expected a ModelScan JSON report with issues. Run modelscan with -r json.",
    );
  const summary = record(document["summary"], "ModelScan summary");
  const root = scanRoot(summary);
  const version = text(summary["modelscan_version"]);
  const issues = array(document["issues"], "ModelScan issues").map((value) =>
    record(value, "ModelScan issue"),
  );
  return normalizeRecords(
    issues,
    (issue) => {
      const { path, member } = issueLocation(issue, root);
      return validateExternalEvidence(
        {
          title: requiredText(issue["description"], "ModelScan description"),
          severity: scannerSeverity(text(issue["severity"])?.toLowerCase()),
          description: member && `Found in archive member ${member}.`,
          locations: [{ path }],
          source_scan_id: null,
          source_data: structuredClone({
            format: modelscanReportFormat,
            modelscan_version: version,
            scan_root: root,
            issue,
          }),
        },
        "local",
      );
    },
    (issue) => {
      const { path, member } = issueLocation(issue, root);
      return stableId("modelscan", [
        path,
        member,
        requiredText(issue["scanner"], "ModelScan scanner"),
        requiredText(issue["module"], "ModelScan module"),
        requiredText(issue["operator"], "ModelScan operator"),
      ]);
    },
    "local",
    {
      report: {
        format: modelscanReportFormat,
        repositoryUrl,
        modelscan_version: version,
        scan_root: root,
      },
    },
  );
}

/** Check the declared repository, and that each model file is in the selected checkout. */
export async function modelscanSourceRepository(
  input: ExternalFindings,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
  repository: string,
): Promise<ExternalSourceRepository> {
  const url = declaredScannerRepositoryUrl(declared, "ModelScan", "local");
  if (input.report?.["format"] !== modelscanReportFormat)
    throw new CodexSecurityError(
      "ModelScan imports require a report from the modelscan reader.",
    );
  for (const claim of [
    input.report["repositoryUrl"],
    ...references.map((ref) => ref.url),
  ])
    if (
      repositoryUrlKey(
        declaredScannerRepositoryUrl(claim, "ModelScan", "local"),
      ) !== repositoryUrlKey(url)
    )
      throw new CodexSecurityError(
        "ModelScan repository URL does not match --source-repository-url.",
      );
  const files = new Set<string>();
  for (const { evidence } of input.findings) {
    validateExternalEvidence(evidence, "local");
    const data = evidence.source_data;
    if (data?.["format"] !== modelscanReportFormat)
      throw new CodexSecurityError(
        "ModelScan findings must retain their native issue.",
      );
    const { path } = issueLocation(
      record(data["issue"], "ModelScan retained issue"),
      text(data["scan_root"]) ?? "",
    );
    const [location, ...others] = evidence.locations ?? [];
    if (!location || others.length > 0 || location.path !== path)
      throw new CodexSecurityError(
        "ModelScan finding locations must match the native issue source.",
      );
    files.add(path);
  }
  // Paths are relative to where ModelScan ran, so a missing file means a different root or checkout.
  for (const file of files)
    if (
      !(
        await stat(join(repository, ...file.split("/"))).catch(() => null)
      )?.isFile()
    )
      throw new CodexSecurityError(
        `${JSON.stringify(file)} is not in ${JSON.stringify(repository)}. Select the checkout that ModelScan scanned, and run modelscan from its root.`,
      );
  return { url };
}
