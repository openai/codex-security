import { realpath, stat } from "node:fs/promises";
import { join, posix } from "node:path";
import type { LocalReaderReport } from "./external-findings-read.js";
import { CodexSecurityError } from "./errors.js";
import type { ExternalFindings } from "./external-findings.js";
import { validateExternalEvidence } from "./external-import-contract.js";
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
import { hostedSource, localScannerUrl } from "./scanner-repository-url.js";
import { isWithin } from "./trusted-executable.js";

export const modelscan = {
  label: "ModelScan",
  format: "modelscan-json/v1",
  read: readModelScanFindings,
  checkout: modelscanCheckout,
};
type Issue = Record<string, unknown>;
type ModelFile = { path: string; member: string | null };

function sourcePath(value: unknown, separator: unknown) {
  const path = text(value) ?? "";
  return separator === "/" ? path : path.replaceAll("\\", "/");
}

// ModelScan resolves sources relative to the scanned directory or the parent of a scanned file.
function scanScope(summary: Issue) {
  const absolute = requiredText(
    summary["absolute_path"],
    "ModelScan absolute_path",
  );
  const separator = absolute.startsWith("/") ? "/" : "\\";
  const input = sourcePath(summary["input_path"], separator);
  if (!relativePath(input))
    throw new CodexSecurityError(
      "Run ModelScan from the checkout root with a relative --path.",
    );
  const path = posix.normalize(input).replace(/\/$/u, "");
  const directory = sourcePath(absolute, separator).endsWith("/" + path);
  const root = directory ? path : posix.dirname(path);
  return { scan_root: root === "." ? "" : root, separator };
}

// ModelScan writes archive:member. Resolve the separator against actual files
// when possible, because POSIX filenames and archive members can contain colons.
async function modelFile(name: string, root: string, checkout?: string) {
  if (!name || /^[a-z]:/iu.test(name)) return;
  let file: (ModelFile & { present: boolean }) | undefined;
  for (const { index } of name.matchAll(/:|$/gu)) {
    const part = name.slice(0, index);
    if (!(file ? relativePath(part) : repositoryFilePath(part))) break;
    const path = posix.join(root, part);
    if (process.platform === "win32" && path.includes("\\")) break;
    let present = false;
    if (checkout) {
      try {
        const actual = await realpath(join(checkout, path));
        present = isWithin(checkout, actual) && (await stat(actual)).isFile();
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENAMETOOLONG" && file)
          break;
      }
    }
    if (present && file?.present)
      throw new CodexSecurityError(
        "Ambiguous ModelScan archive source: " + JSON.stringify(name),
      );
    if (!file || present)
      file = { path, member: name.slice(index + 1) || null, present };
    if (!checkout || process.platform === "win32") break;
  }
  return file;
}

function issueId(issue: Issue, file?: ModelFile) {
  if (!file)
    throw new CodexSecurityError(
      "ModelScan issue source must be a relative file path.",
    );
  return stableId("modelscan", [
    file.path,
    file.member,
    requiredText(issue["scanner"], "ModelScan scanner"),
    requiredText(issue["module"], "ModelScan module"),
    requiredText(issue["operator"], "ModelScan operator"),
  ]);
}

/** Read a saved ModelScan JSON report. A checkout disambiguates literal colons in filenames. */
export async function readModelScanFindings(
  path: string,
  sourceRepositoryUrl: string,
  repository?: string,
): Promise<ExternalFindings> {
  const repositoryUrl = localScannerUrl(modelscan.label, [sourceRepositoryUrl]);
  const document = record(await readScannerJson(path), "ModelScan report");
  const summary = record(document["summary"], "ModelScan summary");
  const scope = {
    format: modelscan.format,
    repositoryUrl,
    modelscan_version: text(summary["modelscan_version"]),
    ...scanScope(summary),
  };
  const issues = array(document["issues"], "ModelScan issues").map((issue) =>
    record(issue, "ModelScan issue"),
  );
  const checkout = repository && (await realpath(repository));
  const rows = [];
  // Identical findings occur for repeated Keras Lambda layers.
  for (const group of Map.groupBy(issues, canonicalJson).values()) {
    const issue = group[0]!;
    const source = sourcePath(issue["source"], scope.separator);
    const file = await modelFile(
      source,
      scope.scan_root,
      source.includes(":") ? checkout : undefined,
    );
    rows.push({ issue, file, occurrences: group.length });
  }
  return normalizeRecords(
    rows,
    ({ issue, file, occurrences }) => {
      const { path, member } = file!;
      return validateExternalEvidence(
        {
          title: requiredText(issue["description"], "ModelScan description"),
          severity: scannerSeverity(text(issue["severity"])?.toLowerCase()),
          description: member && "Found in archive member " + member + ".",
          locations: [{ path }],
          source_data: { ...scope, issue, occurrences },
        },
        "local",
      );
    },
    ({ issue, file }) => issueId(issue, file),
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

async function modelscanCheckout({
  report,
  rows,
  urls,
  repository,
}: LocalReaderReport) {
  const root = report["scan_root"];
  if (typeof root !== "string" || (root && !relativePath(root)))
    throw new CodexSecurityError("Expected a ModelScan scan root.");
  const checkout = await realpath(repository);
  for (const { id, evidence, data } of rows) {
    const issue = record(data["issue"], "ModelScan retained issue");
    const source = sourcePath(issue["source"], report["separator"]);
    const file = await modelFile(source, root, checkout);
    if (!file?.present)
      throw new CodexSecurityError(
        JSON.stringify(file?.path ?? issue["source"]) +
          " is not in the selected ModelScan checkout.",
      );
    const { locations, details } = evidence;
    if (
      data["scan_root"] !== root ||
      data["separator"] !== report["separator"] ||
      id !== issueId(issue, file) ||
      locations?.length !== 1 ||
      locations[0]?.path !== file.path
    )
      throw new CodexSecurityError(
        "ModelScan identity and location must match the native issue.",
      );
    urls.push(data["repositoryUrl"]);
    if (details?.repository) urls.push(details.repository.url);
  }
  return hostedSource(localScannerUrl(modelscan.label, urls));
}
