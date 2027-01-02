import { timestampParts } from "./timestamps.js";
import type { JsonObject } from "./config.js";
import { createObservedFileCollector } from "./observed-files.js";
import {
  readSavedScanLogs,
  savedScanLogBoundaries,
  type ScanLogSource,
} from "./scan-logs.js";

/** Refresh the saved set without replacing evidence from earlier scan attempts. */
export async function refreshObservedFiles(
  scan: ScanLogSource,
  codexHomes: readonly string[],
  record: (args: readonly string[], input: string) => Promise<JsonObject>,
): Promise<ScanLogSource> {
  const targetPath = scan["targetPath"];
  const startedAt = scan.lifecycle?.startedAt;
  // The log reader retains the final scan turn up to the next turn. Only
  // older scans without this boundary need a timestamp cutoff on each event.
  const { completedAt, logCompletedAt } = savedScanLogBoundaries(scan);
  const end = logCompletedAt ?? completedAt;
  if (
    typeof targetPath !== "string" ||
    !startedAt ||
    !Number.isFinite(timestampParts(startedAt).milliseconds) ||
    (end != null && !Number.isFinite(timestampParts(end).milliseconds)) ||
    !scan.executionThreadIds?.length
  )
    return scan;
  const collector = createObservedFileCollector({
    targetPath,
    startedAt,
    completedAt: logCompletedAt ? null : completedAt,
  });
  const logs = await readSavedScanLogs(scan, codexHomes, {
    allowMissingRoot: true,
    includeSavedSessions: true,
    onExecutionEvent: collector.observe,
  });
  // Missing logs cannot establish a measured zero, or erase earlier evidence.
  if (logs.sessions.length === 0) return scan;
  const observedFilesRead = await record(
    ["record-observed-files"],
    JSON.stringify({ scanId: scan.scanId, files: collector.files() }),
  );
  return { ...scan, observedFilesRead };
}
