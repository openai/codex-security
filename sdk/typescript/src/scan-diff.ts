import { bundledPluginRoot } from "./bundled-plugin.js";
import { loadContract } from "./contract.js";
import { lstat } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { readRegularInputFile } from "./prompt-files.js";
import {
  resolveInputPath,
  resolveParentTraversal,
  type ProcessEnvironment,
} from "./runtime.js";
import { CodexSecurityError } from "./errors.js";
import { asRecord, isRecord } from "./record.js";

/** Canonical finding identity used to pair issues across saved scans. */
export const SCAN_DIFF_IDENTITY_FIELD = "findingId" as const;

/**
 * `findingId` is derived from the scan target, `ruleId`, `identity.anchor`,
 * and optional `identity.instance`. Title, summary, and other description
 * fields are not part of the identity, so rewriting a description does not
 * count as a new finding.
 */
export const SCAN_DIFF_IDENTITY_RULE =
  "Findings are the same issue when they share findingId. That ID is derived from the scan target, ruleId, identity.anchor, and optional identity.instance. Title and summary are not part of the identity.";

const EMPTY_SUMMARY = { new: 0, not_observed: 0, persisting: 0, unknown: 0 };
const STATUS_ORDER = Object.keys(EMPTY_SUMMARY);

export type ScanDiffStatus = keyof typeof EMPTY_SUMMARY;

export type ScanDiffFinding = {
  findingId?: unknown;
  occurrenceId?: unknown;
  title?: unknown;
  severity?: unknown;
  path?: unknown;
  locations?: unknown;
};

export interface ScanDiffInput {
  scanId: string;
  targetId?: string;
  findings: readonly ScanDiffFinding[];
}

export type ScanDiffEntry = {
  status: ScanDiffStatus;
  findingId: string | null;
  reason?: string;
  title: string;
  severity?: string;
  path?: string;
  beforeOccurrenceId?: string;
  afterOccurrenceId?: string;
  beforeOccurrenceIds?: string[];
  afterOccurrenceIds?: string[];
};

export interface ScanDiffResult {
  beforeScanId: string;
  afterScanId: string;
  identity: {
    field: typeof SCAN_DIFF_IDENTITY_FIELD;
    rule: typeof SCAN_DIFF_IDENTITY_RULE;
  };
  summary: Record<ScanDiffStatus, number>;
  findings: ScanDiffEntry[];
}

export function findingIdentityKey(
  finding: ScanDiffFinding,
): string | undefined {
  return nonblank(finding.findingId)?.trim();
}

export function diffScanFindings(
  before: ScanDiffInput,
  after: ScanDiffInput,
): ScanDiffResult {
  if (before.scanId === after.scanId) {
    throw new CodexSecurityError("Select two different scans to diff.");
  }
  if (before.targetId && after.targetId && before.targetId !== after.targetId) {
    throw new CodexSecurityError("Select scans of the same target to diff.");
  }
  const beforeGroups = groupByIdentity(before.findings);
  const afterGroups = groupByIdentity(after.findings);
  const identities = new Set([...beforeGroups.keys(), ...afterGroups.keys()]);
  const findings: ScanDiffEntry[] = [];
  const summary = { ...EMPTY_SUMMARY };
  // An unidentified record on the opposite side could be a match.
  const afterOnly = before.findings.every(findingIdentityKey)
    ? "new"
    : "unknown";
  const beforeOnly = after.findings.every(findingIdentityKey)
    ? "not_observed"
    : "unknown";
  for (const identity of identities) {
    const previous = beforeGroups.get(identity);
    const current = afterGroups.get(identity);
    const findingId = typeof identity === "string" ? identity : null;
    let status: ScanDiffStatus = "persisting";
    if (findingId === null) status = "unknown";
    else if (!previous) status = afterOnly;
    else if (!current) status = beforeOnly;
    const selected = (current ?? previous)![0]!;
    const entry: ScanDiffEntry = {
      status,
      findingId,
      title: nonblank(selected.title) ?? "Untitled finding",
    };
    if (status === "unknown") {
      const side = previous ? "BEFORE" : "AFTER";
      entry.reason =
        findingId === null
          ? `The ${side} record has no findingId.`
          : `Observed in ${side}. The other scan has records without a findingId.`;
    }
    const severity = findingSeverity(selected);
    const path = findingPath(selected);
    if (severity !== undefined) entry.severity = severity;
    if (path !== undefined) entry.path = path;
    if (previous) assignOccurrenceIds(entry, "before", previous);
    if (current) assignOccurrenceIds(entry, "after", current);
    findings.push(entry);
    summary[status] += 1;
  }
  findings.sort(
    (left, right) =>
      STATUS_ORDER.indexOf(left.status) - STATUS_ORDER.indexOf(right.status) ||
      (left.findingId ?? "").localeCompare(right.findingId ?? "", "en"),
  );
  return {
    beforeScanId: before.scanId,
    afterScanId: after.scanId,
    identity: {
      field: SCAN_DIFF_IDENTITY_FIELD,
      rule: SCAN_DIFF_IDENTITY_RULE,
    },
    summary,
    findings,
  };
}

export async function tryLoadScanDiffFromPath(
  reference: string,
  cwd: string,
  environment?: ProcessEnvironment,
): Promise<(ScanDiffInput & { completionVerified: boolean }) | undefined> {
  if (!isPathReference(reference)) return undefined;
  const path = await resolveParentTraversal(
    resolveInputPath(reference, cwd, environment),
  );
  const stats = await lstat(path, { bigint: true }).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
      throw new CodexSecurityError(
        `Saved scan ${reference} was not found at ${path}.`,
        { cause: error },
      );
    },
  );
  let directory = path;
  if (!stats.isDirectory()) {
    if (!stats.isFile() || !isFindingsFileName(path)) {
      throw new CodexSecurityError(
        `Expected a scan directory or findings.json file at ${path}.`,
      );
    }
    directory = dirname(path);
    try {
      await lstat(join(directory, "scan-manifest.json"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      const text = await readRegularInputFile(path, cwd, stats);
      return {
        ...parseSavedScanFindings(text, path),
        completionVerified: false,
      };
    }
    // A differently cased file can be a distinct file on this filesystem.
    if (basename(path) !== "findings.json") {
      const canonical = await lstat(join(directory, "findings.json"), {
        bigint: true,
      });
      if (canonical.dev !== stats.dev || canonical.ino !== stats.ino)
        throw new CodexSecurityError(
          `${path} is not the manifest's findings.json.`,
        );
    }
  }
  const { manifest, findings } = await loadContract(directory, {
    pluginRoot: await bundledPluginRoot(),
  });
  const { id: scanId, status } = manifest.scan;
  if (status !== "completed")
    throw new CodexSecurityError(`Scan ${scanId} is not complete (${status}).`);
  return {
    scanId,
    findings: findings.findings,
    targetId: manifest.scan.target.targetId,
    completionVerified: true,
  };
}

function parseSavedScanFindings(text: string, source: string): ScanDiffInput {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new CodexSecurityError(`Could not parse findings from ${source}.`, {
      cause: error,
    });
  }
  if (!isRecord(document) || !Array.isArray(document["findings"])) {
    throw new CodexSecurityError(
      `Saved scan ${source} does not contain a findings list.`,
    );
  }
  const findings = document["findings"];
  const { documentType, schemaVersion, scanId, targetId } = document;
  if (
    (documentType !== undefined &&
      documentType !== "codex-security.findings") ||
    (schemaVersion !== undefined && schemaVersion !== "1.0")
  ) {
    throw new CodexSecurityError(
      `Saved scan ${source} has an unsupported findings document.`,
    );
  }
  for (const [index, finding] of findings.entries()) {
    if (!isRecord(finding)) {
      throw new CodexSecurityError(
        `Saved scan ${source} has an invalid finding at index ${index}.`,
      );
    }
  }
  if (typeof scanId !== "string" || !scanId.trim()) {
    throw new CodexSecurityError(
      `Saved scan ${source} does not contain a scan ID.`,
    );
  }
  if (targetId === undefined) return { scanId, findings };
  if (typeof targetId !== "string" || !targetId.trim())
    throw new CodexSecurityError(
      `Saved scan ${source} has an invalid target ID.`,
    );
  return { scanId, targetId, findings };
}

function groupByIdentity(
  findings: readonly ScanDiffFinding[],
): Map<string | symbol, ScanDiffFinding[]> {
  // A finding without a stable ID stays unmatched, even when occurrence IDs overlap.
  return Map.groupBy(
    findings,
    (finding) => findingIdentityKey(finding) ?? Symbol(),
  );
}

function assignOccurrenceIds(
  entry: ScanDiffEntry,
  side: "before" | "after",
  findings: readonly ScanDiffFinding[],
): void {
  const ids = findings
    .map((finding) => nonblank(finding.occurrenceId))
    .filter((id) => id !== undefined);
  if (ids.length === 1) {
    entry[`${side}OccurrenceId`] = ids[0];
  } else if (ids.length > 1) {
    entry[`${side}OccurrenceIds`] = ids;
  }
}

function nonblank(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

function findingSeverity({ severity }: ScanDiffFinding): string | undefined {
  return nonblank(asRecord(severity)?.["level"] ?? severity);
}

function findingPath(finding: ScanDiffFinding): string | undefined {
  const path = nonblank(finding.path);
  if (path !== undefined) return path;
  const locations = finding.locations;
  if (!Array.isArray(locations)) return;
  // Saved catalogue rows put the root control first; exported artifacts preserve input order.
  const location =
    locations.find(
      (entry) => isRecord(entry) && entry["role"] === "root_control",
    ) ?? locations.find(isRecord);
  return nonblank(location?.["path"]);
}

function isPathReference(value: string): boolean {
  return (
    value === "~" ||
    value.startsWith(".") ||
    value.includes("/") ||
    value.includes("\\") ||
    isFindingsFileName(value)
  );
}

function isFindingsFileName(value: string): boolean {
  return /(^|[/\\])findings\.json$/iu.test(value);
}
