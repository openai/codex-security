import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import {
  compareCodePoints,
  parseJson,
  requireFiniteNumbers,
} from "../helpers/json.ts";
import { isArray, isRecord, isStringList } from "../record.ts";
import { historicalTime } from "./completion-time.ts";

// Node 22 truncates SQLite text at embedded NULs, including in saved names.
const textColumns = `
  id name parent_scan_id continuation_thread_id target_id target_path target_revision
  target_summary mode scope scan_dir model reasoning_effort status phase handoff_status
  canceled_at started_at updated_at completed_at log_completed_at cost_json
  completion_warnings_json
`
  .trim()
  .split(/\s+/u);
const scanText = textColumns
  .map((column) => `CAST(scans.${column} AS BLOB) AS ${column}`)
  .join(", ");
export const reviewedFileCount =
  "(SELECT COUNT(*) FROM standard_reviewed_files WHERE scan_id = scans.id)";
const scanValues = `
  ${reviewedFileCount} AS files_reviewed,
  scans.recipe_json IS NOT NULL AS recipe_available,
  lifecycle.snapshot AS lifecycle_json,
  progress.reportable_findings_count, progress.scope_file_count,
  progress.review_items_completed, progress.review_items_total,
  json_remove(progress.last_observed_phase_json, '$.version') AS last_observed_phase_json,
  CAST(progress.updated_at AS BLOB) AS progress_updated_at,
  (SELECT COUNT(*) FROM finding_occurrences WHERE scan_id = scans.id) AS finding_count`;

export const scanSummaryColumns = `${scanText}, ${scanValues}`;

// Repository lists validate every scan. Transfer the text fields as one blob
// per row so SQLite preserves embedded NULs and the decoder still rejects
// malformed text, without allocating a separate buffer for every field.
const fields = textColumns.map(
  (name) => `'${name}',CAST(scans.${name} AS TEXT)`,
);
export const repositoryScanColumns = `
  CAST(json_object(${fields.join(",")}) AS BLOB) AS scan_text, ${scanValues}`;

// Shift UTC seconds into a nonnegative range for every supported year and
// offset. The fractional digits are already normalized without rounding.
const firstSecond = Date.parse("0000-01-01T00:00:00Z") / 1000;

export function scanStartKey(timestamp: unknown): string | null {
  const time = historicalTime(timestamp);
  if (time === null) return null;
  return (
    String(time.second - firstSecond).padStart(12, "0") + "." + time.fraction
  );
}

export function completionKey(completed: unknown, started: unknown) {
  return (
    scanStartKey(completed) ??
    scanStartKey(started) ??
    scanStartKey("1970-01-01T00:00:00Z")!
  );
}

// Coordinator leases have microsecond resolution. Scan history retains all digits.
export function microsecondKey(key: string) {
  const [seconds, fraction] = key.split(".");
  return seconds + fraction.slice(0, 6).padEnd(6, "0");
}

// Use the same precise time keys for SQL pagination and in-memory summaries.
export function registerScanTime(database: DatabaseSync, decoder: TextDecoder) {
  database.function("scan_time", { deterministic: true }, (value) =>
    value === null ? null : scanStartKey(decoder.decode(value as Uint8Array)),
  );
}

export function latestActivity(scan: string, progress: string) {
  if (scan === progress) return scan;
  const a = scanStartKey(scan) ?? "";
  const b = scanStartKey(progress) ?? "";
  if (a === b) return compareCodePoints(scan, progress) >= 0 ? scan : progress;
  return a > b ? scan : progress;
}

// Legacy records labeled an unreadable directory as both a gap and a thread.
export function receiptScope<T>(scope: T[]) {
  return scope.some((id) => id === "worker-receipts")
    ? scope.filter((id) => id !== "thread:worker-receipts")
    : scope;
}

export function storedCompletionWarnings(value: SQLOutputValue): string[] {
  const warnings = parseJson(String(value));
  if (!isStringList(warnings))
    throw new Error(
      "Stored scan completion warnings must be a list of strings.",
    );
  return warnings;
}

export function storedCost(value: SQLOutputValue) {
  if (value === null) return {};
  const stored = parseJson(String(value));
  if (!isRecord(stored)) return {};
  if (!("usage" in stored)) return { cost: stored };
  if (isRecord(stored.usage) && isArray(stored.usage.coverageScope))
    stored.usage.coverageScope = receiptScope(stored.usage.coverageScope);
  return {
    usage: stored.usage,
    ...(isRecord(stored.cost) ? { cost: stored.cost } : {}),
  };
}

export function scanSummary(row: Record<string, SQLOutputValue>) {
  const updatedAt = latestActivity(
    String(row.updated_at),
    String(row.progress_updated_at),
  );
  const summary = {
    completedAt: row.completed_at,
    logCompletedAt: row.log_completed_at,
    continuationThreadId: row.continuation_thread_id,
    ...storedCost(row.cost_json),
    ...("in_current_worktree" in row
      ? { inCurrentWorktree: Boolean(row.in_current_worktree) }
      : {}),
    lifecycle: parseJson(String(row.lifecycle_json)),
    ...(row.completion_warnings_json === "[]"
      ? {}
      : { warnings: storedCompletionWarnings(row.completion_warnings_json) }),
    findingCount: row.finding_count,
    handoffStatus: row.handoff_status,
    mode: row.mode,
    model: row.model,
    name: row.name,
    parentScanId: row.parent_scan_id,
    progress: {
      candidates: { reportable: row.reportable_findings_count },
      coverage: {
        closedRows: row.review_items_completed,
        filesTotal: row.scope_file_count,
        ...(row.files_reviewed ? { filesReviewed: row.files_reviewed } : {}),
        worklistRows: row.review_items_total,
      },
      ...(row.last_observed_phase_json != null && {
        lastObservedPhase: parseJson(String(row.last_observed_phase_json)),
      }),
      phase: row.phase,
      status: row.canceled_at ? "canceled" : row.status,
      updatedAt: row.progress_updated_at,
    },
    recipeAvailable: Boolean(row.recipe_available),
    reasoningEffort: row.reasoning_effort,
    scanDir: row.scan_dir,
    scanId: row.id,
    scope: row.scope,
    startedAt: row.started_at,
    targetId: row.target_id,
    targetPath: row.target_path,
    targetRevision: row.target_revision,
    targetSummary: row.target_summary,
    updatedAt,
  };
  requireFiniteNumbers(summary);
  return summary;
}
