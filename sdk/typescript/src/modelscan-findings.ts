import { realpath, stat } from "node:fs/promises";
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
import { canonicalJson } from "./record.js";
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
import { isWithin } from "./trusted-executable.js";

export const modelscanReportFormat = "modelscan-json/v1";
type NativeRecord = Record<string, unknown>;

function repositoryUrl(value: unknown) {
  return declaredScannerRepositoryUrl(value, "ModelScan", "local");
}

// ModelScan makes sources relative to absolute_path, the scanned directory
// or the parent of a single input file.
function scanRoot(summary: NativeRecord) {
  const input = relativePath(summary["input_path"]);
  if (!input)
    throw new CodexSecurityError(
      "Run ModelScan from the checkout root with a relative --path.",
    );
  const path = posix.normalize(input).replace(/\/$/u, "");
  if (path === ".") return "";
  const absolute = requiredText(
    summary["absolute_path"],
    "ModelScan absolute_path",
  ).replaceAll("\\", "/");
  const directory = absolute.endsWith(`/${path}`) ? path : posix.dirname(path);
  return directory === "." ? "" : directory;
}

// PyTorch and Keras archive sources name the outer file followed by :member.
function issueLocation(issue: NativeRecord, root: string) {
  const source = requiredText(issue["source"], "ModelScan source").replaceAll(
    "\\",
    "/",
  );
  const [file, ...members] = source.split(":");
  const path = repositoryFilePath(file);
  if (!path || /^[a-z]:/iu.test(source))
    throw new CodexSecurityError(
      "ModelScan issue source must be a relative file path.",
    );
  return { path: posix.join(root, path), member: members.join(":") || null };
}

function issueId(issue: NativeRecord, root: string) {
  const { path, member } = issueLocation(issue, root);
  return stableId("modelscan", [
    path,
    member,
    requiredText(issue["scanner"], "ModelScan scanner"),
    requiredText(issue["module"], "ModelScan module"),
    requiredText(issue["operator"], "ModelScan operator"),
  ]);
}

/** Read a saved `modelscan -r json` report. */
export async function readModelScanFindings(
  path: string,
  sourceRepositoryUrl: string,
): Promise<ExternalFindings> {
  const url = repositoryUrl(sourceRepositoryUrl);
  const document = record(await readScannerJson(path), "ModelScan report");
  const summary = record(document["summary"], "ModelScan summary");
  const scope = {
    format: modelscanReportFormat,
    repositoryUrl: url,
    modelscan_version: text(summary["modelscan_version"]),
    scan_root: scanRoot(summary),
  };
  const issues = array(document["issues"], "ModelScan issues").map((value) =>
    record(value, "ModelScan issue"),
  );
  // Multiple Lambda layers in one Keras model produce identical issue records.
  const groups = Map.groupBy(issues, canonicalJson);
  return normalizeRecords(
    [...groups.values()],
    (group) => {
      const issue = group[0]!;
      const { path, member } = issueLocation(issue, scope.scan_root);
      return validateExternalEvidence(
        {
          title: requiredText(issue["description"], "ModelScan description"),
          severity: scannerSeverity(text(issue["severity"])?.toLowerCase()),
          description: member && `Found in archive member ${member}.`,
          locations: [{ path }],
          source_data: { ...scope, issue, occurrences: group.length },
        },
        "local",
      );
    },
    (group) => issueId(group[0]!, scope.scan_root),
    "local",
    {
      report: {
        ...scope,
        issue_count: issues.length,
        errors: document["errors"],
      },
    },
  );
}

/** Bind normalized findings to their retained issues and the selected checkout. */
export async function modelscanSourceRepository(
  input: ExternalFindings,
  declared: string | undefined,
  references: readonly ExternalSourceRepository[],
  repository: string,
): Promise<ExternalSourceRepository> {
  const url = repositoryUrl(declared);
  const { format, scan_root: root, repositoryUrl: claim } = input.report ?? {};
  if (
    format !== modelscanReportFormat ||
    typeof root !== "string" ||
    (root && !relativePath(root))
  )
    throw new CodexSecurityError(
      "Expected a report from the ModelScan reader.",
    );
  const claims = new Set([claim, ...references.map((ref) => ref.url)]);
  const files = new Set<string>();
  for (const { source_finding_id, evidence } of input.findings) {
    validateExternalEvidence(evidence, "local");
    const data = evidence.source_data;
    const issue = record(data?.["issue"], "ModelScan retained issue");
    const { path } = issueLocation(issue, root);
    if (
      data?.["format"] !== format ||
      data["scan_root"] !== root ||
      source_finding_id !== issueId(issue, root) ||
      evidence.locations?.length !== 1 ||
      evidence.locations[0]?.path !== path
    )
      throw new CodexSecurityError(
        "ModelScan identity and location must match the native issue.",
      );
    claims.add(data["repositoryUrl"]);
    if (evidence.details?.repository)
      claims.add(evidence.details.repository.url);
    files.add(path);
  }
  for (const source of claims)
    if (repositoryUrlKey(repositoryUrl(source)) !== repositoryUrlKey(url))
      throw new CodexSecurityError(
        "ModelScan repository URL does not match --source-repository-url.",
      );
  for (const file of files) {
    const path = await realpath(join(repository, file)).catch(() => null);
    if (!path || !isWithin(repository, path) || !(await stat(path)).isFile())
      throw new CodexSecurityError(
        `${JSON.stringify(file)} is not in ${JSON.stringify(repository)}. Select the checkout that ModelScan scanned.`,
      );
  }
  return { url };
}
