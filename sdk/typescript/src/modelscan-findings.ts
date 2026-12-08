import { lstat, realpath, stat } from "node:fs/promises";
import { join, posix } from "node:path";
import { CodexSecurityError } from "./errors.js";
import type { ExternalSourceRepository } from "./external-findings.js";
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
import {
  hostedSource,
  declaredScannerRepositoryUrl,
} from "./scanner-repository-url.js";
import { isWithin } from "./trusted-executable.js";

export const modelscanReportFormat = "modelscan-json/v1";
type Issue = Record<string, unknown>;
type ModelFile = { path: string; member: string | null };

function sourceUrl(url: unknown) {
  return declaredScannerRepositoryUrl(url, "ModelScan", "local");
}

async function checkoutEntry(checkout: string, path: string) {
  if (process.platform === "win32" && /[\\:]/u.test(path)) return;
  const candidate = join(checkout, path);
  try {
    const actual = await realpath(candidate);
    if (!isWithin(checkout, actual))
      throw new CodexSecurityError(
        JSON.stringify(path) +
          " resolves outside the selected ModelScan checkout.",
      );
    return await stat(actual);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENAMETOOLONG") throw error;
    // Only stop extending the name if its spelling is too long. Its final
    // component can be a short symlink with an overlong target.
    await lstat(candidate);
  }
}

// ModelScan paths are relative to the directory input or the parent of a file input.
async function modelLocator(repository: string, summary: Issue) {
  const absolute = requiredText(
    summary["absolute_path"],
    "ModelScan absolute_path",
  );
  function sourcePath(value: unknown) {
    const path = text(value) ?? "";
    return absolute.startsWith("/") ? path : path.replaceAll("\\", "/");
  }
  const checkout = await realpath(repository);
  const input = sourcePath(summary["input_path"]);
  if (!relativePath(input))
    throw new CodexSecurityError(
      "Run ModelScan from the checkout root with a relative --path.",
    );
  const path = posix.normalize(input);
  const entry = await checkoutEntry(checkout, path);
  if (!entry)
    throw new CodexSecurityError(
      "ModelScan input is outside or missing from the checkout.",
    );
  const root = entry.isFile() ? posix.dirname(path) : path;
  return async (issue: Issue) => {
    // ModelScan writes archive:member. Either component may itself contain colons.
    const name = sourcePath(issue["source"]);
    if (/^[a-z]:/iu.test(name)) return;
    let file: ModelFile | undefined;
    for (const { index } of name.matchAll(/:|$/gu)) {
      const part = name.slice(0, index);
      if (!part.includes(":") && !repositoryFilePath(part)) return;
      if (!relativePath(part)) break;
      const candidate = posix.join(root, part);
      if (entry.isFile() && candidate !== path) continue;
      try {
        if (!(await checkoutEntry(checkout, candidate))?.isFile()) continue;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENAMETOOLONG") break;
        if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP")
          continue;
        throw error;
      }
      if (file)
        throw new CodexSecurityError(
          "Ambiguous ModelScan archive source: " + JSON.stringify(name),
        );
      file = { path: candidate, member: name.slice(index + 1) || null };
      if (entry.isFile() || process.platform === "win32") break;
    }
    if (!file)
      throw new CodexSecurityError(
        JSON.stringify(name) + " is not in the selected ModelScan checkout.",
      );
    return file;
  };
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

/** Resolve a saved ModelScan JSON report against the scanned checkout. */
export async function readModelScanFindings(
  path: string,
  sourceRepositoryUrl: string,
  repository: string,
  references: readonly ExternalSourceRepository[],
) {
  const repositoryUrl = sourceUrl(sourceRepositoryUrl);
  if (
    references.some(
      (ref) =>
        repositoryUrlKey(sourceUrl(ref.url)) !==
        repositoryUrlKey(repositoryUrl),
    )
  )
    throw new CodexSecurityError(
      "ModelScan repository URL does not match --source-repository-url.",
    );
  const document = record(await readScannerJson(path), "ModelScan report");
  const summary = record(document["summary"], "ModelScan summary");
  const locate = await modelLocator(repository, summary);
  const scope = {
    format: modelscanReportFormat,
    repositoryUrl,
    modelscan_version: text(summary["modelscan_version"]),
    input_path: summary["input_path"],
  };
  const issues = array(document["issues"], "ModelScan issues").map((issue) =>
    record(issue, "ModelScan issue"),
  );
  const rows = [];
  // Identical findings occur for repeated Keras Lambda layers.
  for (const group of Map.groupBy(issues, canonicalJson).values()) {
    const issue = group[0]!;
    const file = await locate(issue);
    rows.push({ issue, file, occurrences: group.length });
  }
  const findings = normalizeRecords(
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
  return { findings, sourceRepositories: [hostedSource(repositoryUrl)] };
}
