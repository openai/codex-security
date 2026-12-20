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

function invalid(reason: string): never {
  throw new CodexSecurityError(`Invalid ModelScan report: ${reason}`);
}

// ModelScan writes sources relative to the input directory or a file's parent.
async function modelLocator(
  { repository, signal }: LocalReaderContext,
  summary: Record<string, unknown>,
) {
  const checkout = await normalizeRepository(repository, signal);
  const inspect = (path: string) =>
    abortable(() => lstat(path).catch(nullIfMissingPath), signal);
  // A loop or overlong link target does not rule out longer literal names.
  function linkError(error: NodeJS.ErrnoException) {
    if (error.code !== "ELOOP" && error.code !== "ENAMETOOLONG")
      return nullIfMissingPath(error);
  }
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
      const target = await abortable(
        () => realpath(current, { encoding: "buffer" }).catch(linkError),
        signal,
      );
      if (target === undefined) {
        entry = null;
        continue;
      }
      if (target && !isUtf8(target)) invalid("link target must be UTF-8.");
      if (!target || !isWithin(checkout, target.toString()))
        invalid(`broken link or outside checkout: ${JSON.stringify(path)}`);
      current = target.toString();
      entry = await inspect(current);
    }
    return entry;
  }

  const absolute = requiredText(summary["absolute_path"], "absolute_path");
  const posixSource = absolute.startsWith("/");
  function sourcePath(key: string, value: unknown) {
    const path = requiredText(value, key);
    if (!path.isWellFormed()) invalid("path contains invalid Unicode.");
    if (win32.isAbsolute(path) || (!posixSource && win32.parse(path).root))
      invalid(`${key} must use relative paths.`);
    return posixSource ? path : path.replaceAll("\\", "/");
  }
  const unsafe = (path: string) =>
    path.includes("\0") ||
    path.split("/").includes("..") ||
    (process.platform === "win32" && /[\\:]/u.test(path));
  const input = sourcePath("input_path", summary["input_path"]);
  if (unsafe(input)) invalid("requires a checkout-relative input_path.");
  const path = posix.normalize(input);
  const entry = await checkoutEntry(path);
  if (!entry?.isFile() && !entry?.isDirectory())
    invalid("input must be a file or directory.");
  const filename = entry.isFile() ? posix.basename(path) : undefined;
  const files = new Map<string, ModelFile>();
  return async (source: unknown) => {
    // ModelScan writes archive:member. Either component may itself contain colons.
    const name = sourcePath("source", source);
    if (filename) {
      if (name !== filename && !name.startsWith(filename + ":"))
        invalid(`${JSON.stringify(name)} does not match the input file.`);
      return { path, member: name.slice(filename.length + 1) || null };
    }
    let file = files.get(name);
    if (file) return file;
    for (const { index } of name.matchAll(/:|$/gu)) {
      const part = name.slice(0, index);
      // Neither "." nor ".." names a file, but ".:name" and "..:name" can.
      if ([".", ".."].includes(posix.basename(part))) continue;
      if (unsafe(part)) break;
      const candidate = posix.join(path, part);
      const entry = await checkoutEntry(candidate).catch(
        (error: NodeJS.ErrnoException) => {
          if (error.code !== "ENAMETOOLONG") throw error;
        },
      );
      if (entry === undefined) break;
      if (!entry?.isFile()) continue;
      if (file) invalid(`Ambiguous archive source: ${JSON.stringify(name)}`);
      file = { path: candidate, member: name.slice(index + 1) || null };
    }
    if (!file) invalid(`${JSON.stringify(name)} is not in the checkout.`);
    files.set(name, file);
    return file;
  };
}

export async function readModelScanFindings(
  path: string,
  repositoryUrl = "",
  local?: LocalReaderContext,
) {
  if (!local) invalid("requires a local checkout.");
  const document = record(await readScannerJson(path), "ModelScan report");
  const summary = record(document["summary"], "ModelScan summary");
  const issues = array(document["issues"], "ModelScan issues").map((row) =>
    record(row, "ModelScan issue"),
  );
  const total = summary["total_issues"];
  if (total !== undefined && total !== issues.length)
    invalid("total_issues must match the number of issues.");
  const levels = summary["total_issues_by_severity"];
  if (levels !== undefined) {
    const counts = record(levels, "total_issues_by_severity");
    const actual = Map.groupBy(issues, (issue) =>
      text(issue["severity"])?.toUpperCase(),
    );
    for (const [level, count] of Object.entries(counts)) {
      if (count !== (actual.get(level)?.length ?? 0))
        invalid(`total_issues_by_severity disagrees for ${level}.`);
      actual.delete(level);
    }
    if (actual.size) invalid("total_issues_by_severity omits a severity.");
  }
  function fileCount(group: "scanned" | "skipped") {
    if (summary[group] === undefined) return;
    const data = record(summary[group], group);
    const key = `total_${group}`;
    const count = data[key];
    const files = data[`${group}_files`];
    const size = files === undefined ? undefined : array(files, group).length;
    if (count === undefined) return size;
    if (!isSafeNonNegativeInteger(count))
      invalid(`${key} must be a nonnegative integer.`);
    if (size !== undefined && count !== size)
      invalid(`${key} disagrees with ${group}_files.`);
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
    if (issues.length) invalid("reported issues without scanned files.");
    errors.push({ description: "ModelScan scanned no files." });
  } else if (scanned === undefined && !issues.length && !errors.length) {
    errors.push({
      description:
        "An empty ModelScan report requires total_scanned or scanned_files to confirm coverage.",
    });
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
    const issue = issues[group[0]!]!;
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
