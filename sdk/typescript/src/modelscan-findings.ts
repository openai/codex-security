import { isUtf8 } from "node:buffer";
import { lstat, realpath } from "node:fs/promises";
import { join, posix, win32 } from "node:path";
import { CodexSecurityError } from "./errors.js";
import { validateExternalEvidence } from "./external-import-contract.js";
import type { LocalReaderContext } from "./external-findings-read.js";
import { canonicalJson } from "./record.js";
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
import {
  abortable,
  normalizeRepository,
  nullIfMissingPath,
} from "./targets.js";
import { isWithin } from "./trusted-executable.js";
import { isSafeNonNegativeInteger } from "./value.js";

export const modelscanReportFormat = "modelscan-json/v1";
type ModelFile = { path: string; member: string | null };

// ModelScan writes sources relative to the input directory or a file's parent.
async function modelLocator(
  { repository, signal }: LocalReaderContext,
  summary: Record<string, unknown>,
) {
  const checkout = await normalizeRepository(repository, signal);
  const inspect = (path: string) =>
    abortable(() => lstat(path).catch(nullIfMissingPath), signal);
  // A missing leaf (null) might be part of a longer name. A missing or
  // non-directory parent (undefined) rules out every longer archive prefix.
  async function checkoutEntry(path: string) {
    let current = checkout;
    let entry;
    for (const part of path.split("/")) {
      if (entry !== undefined && !entry?.isDirectory()) return;
      current = join(current, part);
      entry = await inspect(current);
      if (!entry?.isSymbolicLink()) continue;
      // Validate the link before probing any descendant.
      let target;
      try {
        target = await abortable(
          () => realpath(current, { encoding: "buffer" }),
          signal,
        );
      } catch (error) {
        // An overlong link target says nothing about longer archive names.
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENAMETOOLONG" || code === "ELOOP") {
          entry = null;
          continue;
        }
        target = nullIfMissingPath(error as NodeJS.ErrnoException);
      }
      if (target && !isUtf8(target))
        throw new CodexSecurityError("ModelScan link target must be UTF-8.");
      if (!target || !isWithin(checkout, target.toString()))
        throw new CodexSecurityError(
          `${JSON.stringify(path)} has a broken link or resolves outside the selected ModelScan checkout.`,
        );
      current = target.toString();
      entry = await inspect(current);
    }
    return entry;
  }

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
  const input = sourcePath(summary["input_path"]);
  if (rooted(input) || unsafe(input))
    throw new CodexSecurityError("Use a checkout-relative input_path.");
  const path = posix.normalize(input);
  const entry = await checkoutEntry(path);
  if (!entry?.isFile() && !entry?.isDirectory())
    throw new CodexSecurityError("Expected a ModelScan file or directory.");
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
          `${JSON.stringify(name)} does not match the ModelScan input file.`,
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
        const entry = await checkoutEntry(candidate);
        if (entry === undefined) break;
        if (!entry?.isFile()) continue;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENAMETOOLONG") break;
        throw error;
      }
      if (file)
        throw new CodexSecurityError(
          `Ambiguous ModelScan archive source: ${JSON.stringify(name)}`,
        );
      file = { path: candidate, member: name.slice(index + 1) || null };
    }
    if (!file)
      throw new CodexSecurityError(
        `${JSON.stringify(name)} is not in the selected ModelScan checkout.`,
      );
    files.set(name, file);
    return file;
  };
}

export async function readModelScanFindings(
  path: string,
  repositoryUrl = "",
  local?: LocalReaderContext,
) {
  if (!local)
    throw new CodexSecurityError("ModelScan requires a local checkout.");
  const document = record(await readScannerJson(path), "ModelScan report");
  const summary = record(document["summary"], "ModelScan summary");
  const issues = array(document["issues"], "ModelScan issues");
  const total = summary["total_issues"];
  if (total !== undefined && total !== issues.length)
    throw new CodexSecurityError(
      "ModelScan total_issues must match the number of issues.",
    );
  function fileCount(group: "scanned" | "skipped") {
    if (summary[group] === undefined) return;
    const key = `total_${group}`;
    const count = record(summary[group], group)[key];
    if (count !== undefined && !isSafeNonNegativeInteger(count))
      throw new CodexSecurityError(
        `ModelScan ${key} must be a nonnegative integer.`,
      );
    return count;
  }
  const scope = {
    format: modelscanReportFormat,
    repositoryUrl,
    modelscan_version: text(summary["modelscan_version"]),
    input_path: summary["input_path"],
  };
  const scanned = fileCount("scanned");
  const errors = optionalArray(document["errors"], "ModelScan errors");
  // ModelScan exits 3 when it scanned nothing, even if errors is empty.
  if (scanned === 0) {
    if (issues.length)
      throw new CodexSecurityError("ModelScan issues without scanned files.");
    errors.push({ description: "ModelScan scanned no files." });
  }
  const report = {
    ...scope,
    issue_count: issues.length,
    total_scanned: scanned,
    total_skipped: fileCount("skipped"),
    errors,
  };
  const locate = await modelLocator(local, summary);
  const rows = [];
  // Repeated Keras layers share evidence, but exclusions refer to input rows.
  const groups = Map.groupBy(issues.keys(), (i) => canonicalJson(issues[i]));
  for (const group of groups.values()) {
    local.signal?.throwIfAborted();
    const issue = record(issues[group[0]!], "ModelScan issue");
    const file = await locate(issue["source"]);
    rows.push({ issue, ...file, group });
  }
  const result = normalizeRecords(
    rows,
    ({ issue, path, member, group }) =>
      validateExternalEvidence(
        {
          title: requiredText(issue["description"], "ModelScan description"),
          severity: scannerSeverity(text(issue["severity"])?.toLowerCase()),
          description: member && "Found in archive member " + member + ".",
          locations: [{ path }],
          source_data: { ...scope, issue, occurrences: group.length },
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
  const excluded = [];
  for (const item of result.excluded)
    for (const index of rows[item.position - 1]!.group)
      excluded.push({ ...item, position: index + 1 });
  excluded.sort((a, b) => a.position - b.position);
  return { ...result, read: issues.length, excluded };
}
