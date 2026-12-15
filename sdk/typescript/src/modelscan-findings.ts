import { lstat, realpath, stat } from "node:fs/promises";
import { join, posix, win32 } from "node:path";
import { CodexSecurityError } from "./errors.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import { asRecord, canonicalJson } from "./record.js";
import {
  array,
  normalizeRecords,
  optionalArray,
  readScannerJson,
  record,
  requiredText,
  scannerSeverity,
  stableId,
  text,
} from "./scanner-import.js";
import { isWithin } from "./trusted-executable.js";

export const modelscanReportFormat = "modelscan-json/v1";
type ModelFile = { path: string; member: string | null };

async function checkoutEntry(checkout: string, path: string) {
  const candidate = join(checkout, path);
  // lstat detects an overlong name even when realpath stops at a missing prefix.
  const entry = await lstat(candidate);
  try {
    const actual = await realpath(candidate);
    if (!isWithin(checkout, actual))
      throw new CodexSecurityError(
        JSON.stringify(path) +
          " resolves outside the selected ModelScan checkout.",
      );
    return entry.isSymbolicLink() ? await stat(actual) : entry;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENAMETOOLONG") throw error;
    // A short link with an overlong target doesn't rule out a longer name.
  }
}

// ModelScan paths are relative to the directory input or the parent of a file input.
async function modelLocator(
  repository: string,
  summary: Record<string, unknown>,
) {
  const absolute = requiredText(summary["absolute_path"], "absolute_path");
  const posixSource = absolute.startsWith("/");
  function sourcePath(value: unknown) {
    const path = requiredText(value, "ModelScan path");
    if (!path.isWellFormed())
      throw new CodexSecurityError("Invalid Unicode in ModelScan path.");
    return posixSource ? path : path.replaceAll("\\", "/");
  }
  const rooted = (path: string) =>
    win32.isAbsolute(path) || (!posixSource && win32.parse(path).root);
  const unsafe = (path: string) =>
    path.includes("\0") ||
    path.split("/").includes("..") ||
    (process.platform === "win32" && /[\\:]/u.test(path));
  const checkout = await realpath(repository);
  const input = sourcePath(summary["input_path"]);
  if (rooted(input) || unsafe(input))
    throw new CodexSecurityError(
      "Use a saved ModelScan report from a trusted scan environment with a checkout-relative input_path.",
    );
  const path = posix.normalize(input);
  const entry = await checkoutEntry(checkout, path);
  if (!entry?.isFile() && !entry?.isDirectory())
    throw new CodexSecurityError(
      "ModelScan input must be a file or directory inside the checkout.",
    );
  const filename = entry.isFile() ? posix.basename(path) : undefined;
  const files = new Map<string, ModelFile>();
  return async (source: unknown) => {
    // ModelScan writes archive:member. Either component may itself contain colons.
    const name = sourcePath(source);
    if (rooted(name))
      throw new CodexSecurityError("ModelScan sources must be relative paths.");
    if (filename) {
      if (name !== filename && !name.startsWith(filename + ":"))
        throw new CodexSecurityError(
          JSON.stringify(name) + " does not match the ModelScan input file.",
        );
      return { path, member: name.slice(filename.length + 1) || null };
    }
    let file = files.get(name);
    if (file) return file;
    for (const { index } of name.matchAll(/:|$/gu)) {
      const part = name.slice(0, index);
      // A trailing ".." can become a literal "..:name" at the next split.
      if (posix.basename(part) === "..") continue;
      if (unsafe(part)) break;
      const candidate = posix.join(path, part);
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
    }
    if (!file)
      throw new CodexSecurityError(
        JSON.stringify(name) + " is not in the selected ModelScan checkout.",
      );
    files.set(name, file);
    return file;
  };
}

export async function readModelScanFindings(
  path: string,
  repositoryUrl = "",
  _references: unknown,
  repository: string | undefined,
) {
  if (!repository)
    throw new CodexSecurityError("ModelScan requires a local checkout.");
  const document = record(await readScannerJson(path), "ModelScan report");
  const summary = record(document["summary"], "ModelScan summary");
  const locate = await modelLocator(repository, summary);
  const scope = {
    format: modelscanReportFormat,
    repositoryUrl,
    modelscan_version: text(summary["modelscan_version"]),
    input_path: summary["input_path"],
  };
  const issues = array(document["issues"], "ModelScan issues");
  const scanned = asRecord(summary["scanned"])?.["total_scanned"];
  const errors = optionalArray(document["errors"], "ModelScan errors");
  // ModelScan exits 3 when it scanned nothing, even if errors is empty.
  if (scanned === 0) {
    if (issues.length)
      throw new CodexSecurityError(
        "ModelScan reported issues but scanned no files.",
      );
    errors.push({ description: "ModelScan scanned no files." });
  }
  const report = {
    ...scope,
    issue_count: issues.length,
    total_scanned: scanned,
    total_skipped: asRecord(summary["skipped"])?.["total_skipped"],
    errors,
  };
  const rows = [];
  // Identical findings occur for repeated Keras Lambda layers.
  for (const group of Map.groupBy(issues, canonicalJson).values()) {
    const issue = record(group[0], "ModelScan issue");
    const file = await locate(issue["source"]);
    rows.push({ issue, ...file, occurrences: group.length });
  }
  return normalizeRecords(
    rows,
    ({ issue, path, member, occurrences }) =>
      validateExternalEvidence(
        {
          title: requiredText(issue["description"], "ModelScan description"),
          severity: scannerSeverity(text(issue["severity"])?.toLowerCase()),
          description: member && "Found in archive member " + member + ".",
          locations: [{ path }],
          source_data: { ...scope, issue, occurrences },
        },
        "local",
      ),
    ({ issue, path, member }) =>
      stableId("modelscan", [
        path,
        member,
        requiredText(issue["scanner"], "ModelScan scanner"),
        requiredText(issue["module"], "ModelScan module"),
        requiredText(issue["operator"], "ModelScan operator"),
      ]),
    "local",
    { report },
  );
}
