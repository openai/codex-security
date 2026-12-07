import { z } from "zod";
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
import { nullIfMissingFile } from "./targets.js";
import { asRecord, isRecord } from "./record.js";

export const SCAN_DIFF_IDENTITY_FIELD = "findingId" as const;
export const SCAN_DIFF_IDENTITY_RULE =
  "Counts show where each findingId appears. Drafts can derive IDs from scan-local candidate IDs or titles. Use scans compare to assess root causes.";

const EMPTY_SUMMARY = { after_only: 0, before_only: 0, both: 0, missing_id: 0 };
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
  for (const identity of identities) {
    const previous = beforeGroups.get(identity);
    const current = afterGroups.get(identity);
    const findingId = typeof identity === "string" ? identity : null;
    let status: ScanDiffStatus = "both";
    if (findingId === null) status = "missing_id";
    else if (!previous) status = "after_only";
    else if (!current) status = "before_only";
    const selected = (current ?? previous)![0]!;
    const entry: ScanDiffEntry = {
      status,
      findingId,
      title: nonblank(selected.title) ?? "Untitled finding",
    };
    if (findingId === null)
      entry.reason = previous
        ? "The BEFORE record has no findingId."
        : "The AFTER record has no findingId.";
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
    const manifest = await lstat(join(directory, "scan-manifest.json")).catch(
      nullIfMissingFile,
    );
    if (!manifest) {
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

const savedId = z.string().regex(/\S/u, "Expected a nonblank ID");
const detachedFindings = z.object({
  documentType: z.literal("codex-security.findings").optional(),
  schemaVersion: z.literal("1.0").optional(),
  scanId: savedId,
  targetId: savedId.optional(),
  findings: z
    .custom<ScanDiffFinding[]>(Array.isArray, "Expected a findings list")
    .superRefine((rows, ctx) => {
      const index = rows.findIndex((row) => !isRecord(row));
      if (index !== -1)
        ctx.addIssue({
          code: "custom",
          path: [index],
          message: "Expected a finding object",
        });
    }),
});

function parseSavedScanFindings(text: string, source: string): ScanDiffInput {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new CodexSecurityError(`Could not parse findings from ${source}.`, {
      cause: error,
    });
  }
  const parsed = detachedFindings.safeParse(document);
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!;
    throw new CodexSecurityError(
      `Invalid findings document ${source} (${issue.path.join(".") || "document"}): ${issue.message}`,
    );
  }
  const { scanId, targetId, findings } = parsed.data;
  return { scanId, ...(targetId === undefined ? {} : { targetId }), findings };
}

function groupByIdentity(
  findings: readonly ScanDiffFinding[],
): Map<string | symbol, ScanDiffFinding[]> {
  // A finding without a recorded ID stays unmatched, even when occurrence IDs overlap.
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
  if (!Array.isArray(finding.locations)) return;
  let first: string | undefined;
  for (const location of finding.locations) {
    const record = asRecord(location);
    const path = nonblank(record?.["path"]);
    if (path && record?.["role"] === "root_control") return path;
    first ??= path;
  }
  return first;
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
  return basename(value).toLowerCase() === "findings.json";
}
